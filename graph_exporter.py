#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
graph_exporter.py - Export GEXF pour visualisation réseau dans Gephi.
"""
from __future__ import annotations
import json
from pathlib import Path
from datetime import datetime

try:
    import networkx as nx
    HAVE_NX = True
except ImportError:
    HAVE_NX = False


def build_graph(summaries: dict[str, dict]) -> nx.Graph:
    """
    Construit un graphe GEXF à partir des résumés d'IPs.
    
    Nœuds :
    - IPs (type: ip)
    - ASNs (type: asn) 
    - Organisations (type: org)
    - Pays (type: country)
    
    Arêtes :
    - IP -> ASN (relation: uses_asn)
    - IP -> Organisation (relation: belongs_to)
    - IP -> Pays (relation: located_in)
    """
    if not HAVE_NX:
        raise RuntimeError("module 'networkx' absent -> pip install networkx")
    
    G = nx.Graph()
    G.graph['creator'] = 'IP-Intelligence v1.0'
    G.graph['description'] = f'OSINT network graph - {datetime.now().strftime("%Y-%m-%d %H:%M")}'
    
    # Créer les nœuds et arêtes
    for ip, data in summaries.items():
        # Nœud IP
        ip_attrs = {
            'type': 'ip',
            'country': data.get('country', 'Unknown'),
            'city': data.get('city', ''),
            'org': data.get('org', ''),
            'blocklist_count': len(data.get('blocklists', [])),
            'flags': ','.join(data.get('flags', []))
        }
        
        threat = data.get('threat_assessment', {})
        ip_attrs['threat_score'] = threat.get('score', 0)
        ip_attrs['threat_level'] = threat.get('niveau', 'INCONNU')
        
        G.add_node(f"IP:{ip}", **ip_attrs)
        
        # Lien vers l'ASN
        asn = data.get('asn')
        if asn:
            asn_node = f"AS{asn}"
            if not G.has_node(asn_node):
                G.add_node(asn_node, type='asn', as_number=asn)
            G.add_edge(f"IP:{ip}", asn_node, relation='uses_asn')
        
        # Lien vers l'organisation
        org = data.get('org')
        if org and org != '-':
            org_node = f"ORG:{org}"
            if not G.has_node(org_node):
                G.add_node(org_node, type='organization', name=org)
            G.add_edge(f"IP:{ip}", org_node, relation='belongs_to')
        
        # Lien vers le pays
        country = data.get('country')
        if country:
            country_node = f"COUNTRY:{country}"
            if not G.has_node(country_node):
                G.add_node(country_node, type='country', name=country)
            G.add_edge(f"IP:{ip}", country_node, relation='located_in')
    
    return G


def export_gexf(summaries: dict[str, dict], output_path: str | Path) -> Path:
    """
    Exporte le graphe au format GEXF (lisible par Gephi, Cytoscape, etc.)
    
    Args:
        summaries: Dictionnaire des résumés d'IPs (sortie de ipintel)
        output_path: Chemin du fichier .gexf de sortie
    
    Returns:
        Path: Chemin du fichier généré
    """
    if not HAVE_NX:
        raise RuntimeError("networkx non installé. Installez avec: pip install networkx")
    
    G = build_graph(summaries)
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    
    nx.write_gexf(G, str(output))
    return output


def get_graph_stats(summaries: dict[str, dict]) -> dict:
    """Retourne des statistiques sur le graphe sans l'exporter."""
    if not HAVE_NX:
        return {'error': 'networkx non installé'}
    
    G = build_graph(summaries)
    return {
        'nodes': G.number_of_nodes(),
        'edges': G.number_of_edges(),
        'ip_nodes': sum(1 for n, d in G.nodes(data=True) if d.get('type') == 'ip'),
        'asn_nodes': sum(1 for n, d in G.nodes(data=True) if d.get('type') == 'asn'),
        'org_nodes': sum(1 for n, d in G.nodes(data=True) if d.get('type') == 'organization'),
        'country_nodes': sum(1 for n, d in G.nodes(data=True) if d.get('type') == 'country'),
        'connected_components': nx.number_connected_components(G),
        'avg_degree': sum(dict(G.degree()).values()) / G.number_of_nodes() if G.number_of_nodes() > 0 else 0
    }