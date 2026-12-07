# Remplace le début de web_dashboard.py (lignes 1-33) par ceci :

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
web_dashboard.py - Dashboard web local pour IP-Intelligence.
Thème cyberpunk, zéro appel réseau.
"""
from __future__ import annotations
import json
import pandas as pd
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go

try:
    import gradio as gr
    HAVE_GRADIO = True
except ImportError:
    HAVE_GRADIO = False
    gr = None  # Définit gr pour éviter NameError

# Définit le thème uniquement si Gradio est disponible
if HAVE_GRADIO:
    CYBERPUNK_THEME = gr.themes.Base(
        primary_hue=gr.themes.colors.cyan,
        secondary_hue=gr.themes.colors.purple,
        neutral_hue=gr.themes.colors.slate,
        font=[gr.themes.GoogleFont("Roboto Mono"), "monospace"],
    ).set(
        background_fill_primary="#0a0a0a",
        background_fill_secondary="#1a1a1a",
        border_color_primary="#00ffff",
        color_accent="#ff00ff",
        body_text_color="#00ffff",
    )
else:
    CYBERPUNK_THEME = None


def load_results(json_path: str | Path) -> list[dict]:
    """Charge les résultats depuis le fichier JSON enrichi."""
    path = Path(json_path)
    if not path.exists():
        return []
    
    with open(path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    return data.get('results', [])


def create_overview_tab(results: list[dict]):
    """Onglet Vue d'ensemble avec statistiques globales."""
    if not results:
        return "Aucune donnée chargée", None
    
    # Statistiques générales
    total_ips = len(results)
    countries = {}
    asns = {}
    threat_levels = {'FAIBLE': 0, 'MODÉRÉ': 0, 'ÉLEVÉ': 0, 'CRITIQUE': 0, 'INCONNU': 0}
    blocklist_hits = 0
    tor_vpn_proxy = 0
    
    for r in results:
        s = r.get('summary', {})
        country = s.get('country', 'Unknown')
        countries[country] = countries.get(country, 0) + 1
        
        asn = s.get('asn')
        if asn:
            asns[asn] = asns.get(asn, 0) + 1
        
        threat = s.get('threat_assessment', {})
        level = threat.get('niveau', 'INCONNU')
        threat_levels[level] = threat_levels.get(level, 0) + 1
        
        if s.get('blocklists'):
            blocklist_hits += 1
        
        flags = s.get('flags', [])
        if any(f.startswith(('tor', 'vpn', 'proxy')) for f in flags):
            tor_vpn_proxy += 1
    
    # Stats texte
    stats_md = f"""
## 📊 Statistiques Globales

- **Total d'IPs analysées** : `{total_ips}`
- **Pays distincts** : `{len(countries)}`
- **ASNs distincts** : `{len(asns)}`
- **IPs sur listes noires** : `{blocklist_hits}` ({100*blocklist_hits/total_ips:.1f}%)
- **Tor/VPN/Proxy** : `{tor_vpn_proxy}` ({100*tor_vpn_proxy/total_ips:.1f}%)

### 🎯 Répartition des niveaux de menace
| Niveau | Nombre | % |
|--------|--------|---|
| 🔴 CRITIQUE | {threat_levels['CRITIQUE']} | {100*threat_levels['CRITIQUE']/total_ips:.1f}% |
| 🟠 ÉLEVÉ | {threat_levels['ÉLEVÉ']} | {100*threat_levels['ÉLEVÉ']/total_ips:.1f}% |
| 🟡 MODÉRÉ | {threat_levels['MODÉRÉ']} | {100*threat_levels['MODÉRÉ']/total_ips:.1f}% |
| 🟢 FAIBLE | {threat_levels['FAIBLE']} | {100*threat_levels['FAIBLE']/total_ips:.1f}% |
| ⚪ INCONNU | {threat_levels['INCONNU']} | {100*threat_levels['INCONNU']/total_ips:.1f}% |
"""
    
    # Graphique camembert des pays
    top_countries = sorted(countries.items(), key=lambda x: x[1], reverse=True)[:10]
    df_countries = pd.DataFrame(top_countries, columns=['Pays', 'Nombre'])
    
    # Palette cyberpunk personnalisée (néon)
    cyberpunk_colors = [
        '#00ffff', '#ff00ff', '#ffff00', '#00ff00', '#ff0080',
        '#80ff00', '#0080ff', '#ff8000', '#8000ff', '#00ff80'
    ]
    
    fig_countries = px.pie(
        df_countries,
        values='Nombre',
        names='Pays',
        title='Top 10 des pays',
        color_discrete_sequence=cyberpunk_colors
    )
    fig_countries.update_layout(
        paper_bgcolor='#0a0a0a',
        plot_bgcolor='#1a1a1a',
        font_color='#00ffff'
    )
    
    return stats_md, fig_countries


def create_search_tab(results: list[dict]):
    """Onglet Recherche d'IP individuelle."""
    def search_ip(ip_query: str):
        if not ip_query or not ip_query.strip():
            return "Entrez une adresse IP pour lancer la recherche"
        
        ip_query = ip_query.strip()
        
        # Recherche exacte ou partielle
        matches = []
        for r in results:
            s = r.get('summary', {})
            ip = s.get('ip', '')
            if ip_query == ip or ip_query in ip:
                matches.append(r)
        
        if not matches:
            return f"Aucune IP trouvée pour '{ip_query}'"
        
        # Afficher le premier résultat (ou tous si plusieurs)
        output_md = f"## 🎯 {len(matches)} résultat(s) trouvé(s)\n\n"
        
        for r in matches[:5]:  # Limiter à 5 résultats
            s = r.get('summary', {})
            threat = s.get('threat_assessment', {})
            
            output_md += f"""
### 🌐 {s.get('ip')}

| Information | Valeur |
|-------------|--------|
| **Pays** | {s.get('country', '?')} |
| **Ville** | {s.get('city', '-')} |
| **ASN** | AS{s.get('asn', '-')} |
| **Organisation** | {s.get('org', '-')} |
| **Préfixe réseau** | {s.get('prefix', '-')} |
| **Niveau de menace** | {threat.get('niveau', 'INCONNU')} |
| **Score de risque** | {threat.get('score', 0)}/100 |

**Indicateurs** : {', '.join(s.get('flags', [])) or 'Aucun'}

**Listes noires** : {', '.join(s.get('blocklists', [])) or 'Aucune'}

---
"""
        
        return output_md
    
    return search_ip


def create_table_tab(results: list[dict]):
    """Onglet Tableau complet des résultats."""
    if not results:
        return pd.DataFrame()
    
    # Construire un DataFrame pour affichage
    rows = []
    for r in results:
        s = r.get('summary', {})
        threat = s.get('threat_assessment', {})
        rows.append({
            'IP': s.get('ip'),
            'Pays': s.get('country', '?'),
            'ASN': f"AS{s.get('asn', '-')}" if s.get('asn') else '-',
            'Organisation': s.get('org', '-'),
            'Menace': threat.get('niveau', 'INCONNU'),
            'Score': threat.get('score', 0),
            'Listes noires': len(s.get('blocklists', [])),
            'Flags': ', '.join(s.get('flags', [])) or '-'
        })
    
    return pd.DataFrame(rows)


def launch_dashboard(json_path: str | Path, port: int = 7860, share: bool = False):
    """
    Lance le dashboard web Gradio.
    
    Args:
        json_path: Chemin vers le fichier JSON enrichi
        port: Port local (défaut: 7860)
        share: Créer un lien public temporaire (déconseillé pour usage local)
    """
    if not HAVE_GRADIO:
        raise RuntimeError("gradio non installé. Installez avec: pip install gradio")
    
    results = load_results(json_path)
    
    # Gradio 6.0 : theme passé à launch() au lieu de Blocks()
    with gr.Blocks(title="IP-Intelligence Dashboard") as demo:
        gr.Markdown("""
        # 🕸️ IP-Intelligence Dashboard
        ### Plateforme OSINT locale - Mode Cyberpunk
        
        Analyse visuelle de vos données d'enrichissement IP, 100% hors ligne.
        """)
        
        with gr.Tabs():
            # Onglet 1 : Vue d'ensemble
            with gr.Tab("📊 Vue d'ensemble"):
                stats_md, fig_countries = create_overview_tab(results)
                gr.Markdown(stats_md)
                if fig_countries:
                    gr.Plot(fig_countries)
            
            # Onglet 2 : Recherche
            with gr.Tab("🔍 Recherche IP"):
                search_fn = create_search_tab(results)
                ip_input = gr.Textbox(
                    label="Rechercher une IP",
                    placeholder="Ex: 8.8.8.8 ou 1.2.3",
                    lines=1
                )
                search_output = gr.Markdown()
                ip_input.change(
                    fn=search_fn,
                    inputs=ip_input,
                    outputs=search_output
                )
            
            # Onglet 3 : Tableau complet
            with gr.Tab("📋 Tableau complet"):
                df = create_table_tab(results)
                gr.DataFrame(
                    df,
                    label=f"{len(df)} IPs analysées",
                    wrap=True,
                    datatype="str"
                )
        
        gr.Markdown("""
        ---
        **Outil généré par** [IP-Intelligence](https://github.com/November-Squad/IP-Intelligence)
        *Toutes les données sont traitées localement, aucun appel réseau.*
        """)
    
    # Gradio 6.0 : theme passé ici
    demo.launch(
        server_name="127.0.0.1",
        server_port=port,
        share=share,
        show_error=True,
        theme=CYBERPUNK_THEME
    )


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python web_dashboard.py <fichier.enriched.json>")
        sys.exit(1)
    
    launch_dashboard(sys.argv[1])
