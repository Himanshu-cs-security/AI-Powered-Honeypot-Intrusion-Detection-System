"""
dashboard/components/threat_map.py — World map with neon black theme.
"""

import plotly.graph_objects as go
import pandas as pd

_COLS = [
    "ip","port","service","started_at","ended_at","duration",
    "login_attempts","cmd_count","classification","risk_score",
    "country","city","lat","lon"
]

def world_threat_map(sessions: list) -> go.Figure:
    base_layout = dict(
        geo=dict(
            bgcolor="#000000",
            showland=True,     landcolor="#0a0a12",
            showocean=True,    oceancolor="#000000",
            showcountries=True, countrycolor="#1a1a2e",
            showcoastlines=True, coastlinecolor="#1a1a3a",
            showframe=False,
            projection_type="natural earth",
            lonaxis=dict(gridcolor="#0d0d1a"),
            lataxis=dict(gridcolor="#0d0d1a"),
        ),
        paper_bgcolor="#000000",
        font=dict(color="#aabbcc", family="JetBrains Mono, monospace"),
        margin=dict(l=0, r=0, t=38, b=0),
        height=320,
    )

    if not sessions:
        fig = go.Figure()
        fig.add_annotation(
            text="🌐 AWAITING THREAT TELEMETRY...",
            x=0.5, y=0.5, showarrow=False,
            font=dict(size=16, color="#1a4a2a"),
            xref="paper", yref="paper",
        )
        fig.update_layout(
            **base_layout,
            title=dict(text="🌍 GLOBAL THREAT MAP", font=dict(size=11, color="#00cfff"), x=0),
        )
        return fig

    df = pd.DataFrame(sessions, columns=_COLS)
    df = df[(df["lat"] != 0) | (df["lon"] != 0)]

    if df.empty:
        fig = go.Figure()
        fig.update_layout(**base_layout,
            title=dict(text="🌍 GLOBAL THREAT MAP — No Geo Data", font=dict(size=11, color="#00cfff"), x=0))
        return fig

    agg = df.groupby(["country","city","lat","lon"]).agg(
        attacks=("ip","count"),
        avg_risk=("risk_score","mean"),
        top_class=("classification", lambda x: x.mode()[0] if len(x) > 0 else "Unknown"),
    ).reset_index()

    # Neon color by risk
    def risk_color(r):
        if r >= 70: return "#ff3860"
        if r >= 40: return "#ffbe00"
        return "#00ff88"

    colors = [risk_color(r) for r in agg["avg_risk"]]
    sizes  = agg["attacks"].apply(lambda x: min(6 + x * 4, 35)).tolist()

    fig = go.Figure()

    # Pulsing outer glow rings (large, transparent)
    fig.add_trace(go.Scattergeo(
        lat=agg["lat"], lon=agg["lon"],
        marker=dict(
            size=[s * 2.5 for s in sizes],
            color=["rgba(0,207,255,0.05)"] * len(agg),
            line=dict(width=0),
        ),
        showlegend=False, hoverinfo="skip", mode="markers",
    ))

    # Glow ring
    fig.add_trace(go.Scattergeo(
        lat=agg["lat"], lon=agg["lon"],
        marker=dict(
            size=[s * 1.6 for s in sizes],
            color=["rgba(0,207,255,0.12)"] * len(agg),
            line=dict(width=0),
        ),
        showlegend=False, hoverinfo="skip", mode="markers",
    ))

    # Main dots
    fig.add_trace(go.Scattergeo(
        lat=agg["lat"], lon=agg["lon"],
        text=(
            "<b>" + agg["country"] + " — " + agg["city"] + "</b><br>" +
            "Attacks: " + agg["attacks"].astype(str) + "<br>" +
            "Avg Risk: " + agg["avg_risk"].round(1).astype(str) + "<br>" +
            "Class: " + agg["top_class"]
        ),
        marker=dict(
            size=sizes,
            color=colors,
            line=dict(color="#000000", width=1),
            symbol="circle",
        ),
        hoverinfo="text",
        hovertemplate="%{text}<extra></extra>",
        mode="markers",
        showlegend=False,
    ))

    fig.update_layout(
        **base_layout,
        title=dict(text="🌍 GLOBAL THREAT MAP", font=dict(size=11, color="#00cfff"), x=0),
    )
    return fig
