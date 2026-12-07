# threat_scorer.py - À importer dans ipintel.py
def calculate_threat_score(summary: dict) -> dict:
    """Calcule un score de risque (0-100) basé uniquement sur les données locales."""
    score = 0
    flags = summary.get("flags", [])
    blocklists = summary.get("blocklists", [])
    org = (summary.get("org") or "").lower()
    
    # 1. Listes noires (Pondération forte)
    score += len(blocklists) * 15
    
    # 2. Anonymisation & Proxy
    if any("tor" in f for f in flags): score += 35
    if any("vpn" in f or "proxy" in f for f in flags): score += 20
    
    # 3. Réputation de l'organisation (Heuristique simple)
    risk_keywords = ["bulletproof", "offshore", "anonymous", "hosting", "datacenter"]
    if any(kw in org for kw in risk_keywords): score += 10
    
    # 4. Incohérence géographique (RIR vs Géoloc)
    #rir_country = summary.get("registry", "").upper()
    rir_country = (summary.get("registry") or "").upper()
    geo_country = (summary.get("country") or "").upper()
    if rir_country and geo_country and rir_country != geo_country and len(geo_country) == 2:
        score += 10  # Ex: IP enregistrée au RIPE (Europe) mais géolocalisée en RU ou CN
        
    # 5. Réseaux spéciaux (non routables, mais parfois utilisés en interne de manière suspecte)
    if any("special" in f for f in flags): score += 5

    # Normalisation 0-100
    final_score = min(100, max(0, score))
    
    if final_score < 20: level, color = "FAIBLE", "vert"
    elif final_score < 50: level, color = "MODÉRÉ", "jaune"
    elif final_score < 80: level, color = "ÉLEVÉ", "orange"
    else: level, color = "CRITIQUE", "rouge"
    
    return {
        "score": final_score,
        "niveau": level,
        "couleur": color,
        "facteurs_contributifs": blocklists + [f for f in flags if any(x in f for x in ["tor", "vpn", "proxy", "special"])]
    }
