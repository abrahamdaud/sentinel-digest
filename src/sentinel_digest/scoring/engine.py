"""Explainable risk scoring."""

from __future__ import annotations

from sentinel_digest.matching.engine import MatchResult
from sentinel_digest.models.scoring import Action, RiskLevel, ScoreReason, ScoredCVE
from sentinel_digest.scoring.config import ScoringConfig, load_scoring_config


def _level_from_score(score: float, cfg: ScoringConfig) -> RiskLevel:
    if score >= cfg.p0_threshold:
        return RiskLevel.P0
    if score >= cfg.p1_threshold:
        return RiskLevel.P1
    if score >= cfg.p2_threshold:
        return RiskLevel.P2
    if score >= cfg.p3_threshold:
        return RiskLevel.P3
    return RiskLevel.P4


def _action_for(level: RiskLevel) -> Action:
    return {
        RiskLevel.P0: Action.PATCH_NOW,
        RiskLevel.P1: Action.PATCH_NOW,
        RiskLevel.P2: Action.SCHEDULE,
        RiskLevel.P3: Action.MONITOR,
        RiskLevel.P4: Action.INFO,
    }[level]


def score_one(match: MatchResult, cfg: ScoringConfig) -> ScoredCVE:
    cve = match.cve
    reasons: list[ScoreReason] = []
    total = 0.0

    if cve.in_kev:
        reasons.append(
            ScoreReason(
                factor="KEV",
                detail="Masuk katalog CISA Known Exploited Vulnerabilities",
                weight=cfg.kev_base,
                contribution=cfg.kev_base,
            )
        )
        total += cfg.kev_base
        if cve.kev_ransomware:
            reasons.append(
                ScoreReason(
                    factor="Ransomware",
                    detail="Diketahui digunakan dalam kampanye ransomware",
                    weight=cfg.kev_ransomware_bonus,
                    contribution=cfg.kev_ransomware_bonus,
                )
            )
            total += cfg.kev_ransomware_bonus

    if cve.epss_score is not None:
        contrib = cfg.epss_weight * cve.epss_score
        pct = cve.epss_percentile or 0.0
        detail = f"Skor EPSS {cve.epss_score:.4f} (persentil {pct:.2%})"
        if cve.epss_model_version:
            detail += f", model {cve.epss_model_version}"
        reasons.append(
            ScoreReason(
                factor="EPSS",
                detail=detail,
                weight=cfg.epss_weight,
                contribution=round(contrib, 2),
            )
        )
        total += contrib
    else:
        reasons.append(
            ScoreReason(factor="EPSS", detail="belum ada", weight=cfg.epss_weight, contribution=0.0)
        )

    primary = cve.primary_score
    if primary is not None:
        contrib = cfg.cvss_weight * (primary / 10.0)
        sev = cve.primary_severity or "N/A"
        reasons.append(
            ScoreReason(
                factor="CVSS",
                detail=f"Skor {primary} ({sev})",
                weight=cfg.cvss_weight,
                contribution=round(contrib, 2),
            )
        )
        total += contrib
    else:
        reasons.append(
            ScoreReason(factor="CVSS", detail="belum ada", weight=cfg.cvss_weight, contribution=0.0)
        )

    if match.internet_facing:
        reasons.append(
            ScoreReason(
                factor="Paparan internet",
                detail="Aset terpapar internet",
                weight=cfg.internet_facing_bonus,
                contribution=cfg.internet_facing_bonus,
            )
        )
        total += cfg.internet_facing_bonus

    if match.highest_criticality == "critical":
        reasons.append(
            ScoreReason(
                factor="Kekritisan aset",
                detail="Aset critical",
                weight=cfg.critical_asset_bonus,
                contribution=cfg.critical_asset_bonus,
            )
        )
        total += cfg.critical_asset_bonus
    elif match.highest_criticality == "high":
        reasons.append(
            ScoreReason(
                factor="Kekritisan aset",
                detail="Aset high",
                weight=cfg.high_asset_bonus,
                contribution=cfg.high_asset_bonus,
            )
        )
        total += cfg.high_asset_bonus

    if match.confidence == "pasti":
        reasons.append(
            ScoreReason(
                factor="Kecocokan",
                detail="Pencocokan versi/CPE pasti",
                weight=cfg.match_pasti_bonus,
                contribution=cfg.match_pasti_bonus,
            )
        )
        total += cfg.match_pasti_bonus

    if cve.has_public_poc:
        reasons.append(
            ScoreReason(
                factor="PoC publik",
                detail="Sinyal PoC publik terdeteksi (referensi saja)",
                weight=cfg.public_poc_bonus,
                contribution=cfg.public_poc_bonus,
            )
        )
        total += cfg.public_poc_bonus

    total = min(total, 100.0)
    level = _level_from_score(total, cfg)

    if cve.in_kev and match.matched_items and level in (RiskLevel.P2, RiskLevel.P3, RiskLevel.P4):
        level = RiskLevel.P1
        reasons.append(
            ScoreReason(
                factor="Aturan keras",
                detail="KEV + cocok aset → minimal P1",
                weight=0.0,
                contribution=0.0,
            )
        )

    deadline = None
    if cve.kev_due_date:
        deadline = cve.kev_due_date
        if deadline.tzinfo is None:
            from datetime import timezone

            deadline = deadline.replace(tzinfo=timezone.utc)

    return ScoredCVE(
        cve=cve,
        risk_level=level,
        action=_action_for(level),
        deadline=deadline,
        score=round(total, 2),
        reasons=reasons,
        matched_assets=match.labels,
        match_confidence=match.confidence,
        internet_facing_match=match.internet_facing,
        asset_criticality=match.highest_criticality,
    )


def score_matches(
    matches: list[MatchResult],
    cfg: ScoringConfig | None = None,
) -> list[ScoredCVE]:
    cfg = cfg or load_scoring_config()
    scored = [score_one(m, cfg) for m in matches]
    order = {RiskLevel.P0: 0, RiskLevel.P1: 1, RiskLevel.P2: 2, RiskLevel.P3: 3, RiskLevel.P4: 4}
    scored.sort(key=lambda s: (order[s.risk_level], -s.score))
    return scored
