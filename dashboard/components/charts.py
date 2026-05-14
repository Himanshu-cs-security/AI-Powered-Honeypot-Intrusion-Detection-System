"""
dashboard/components/charts.py — Enhanced Plotly charts, pure-black neon theme.
"""
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np

NEON = {
    "Bot": "#00ff88", "Brute Force": "#ff3860",
    "Manual Attacker": "#bf5fff", "Scanner": "#00cfff", "Unknown": "#556677",
}
COLS = {"SSH": "#00cfff", "HTTP": "#ffbe00", "FTP": "#00ff88", "BAIT": "#bf5fff"}
BL = dict(paper_bgcolor="#000000", plot_bgcolor="#000000",
          font=dict(color="#8899aa", family="JetBrains Mono, monospace"),
          margin=dict(l=10, r=10, t=36, b=10))
GC = "#0a0a14"
_C = ["ip","port","service","started_at","ended_at","duration",
      "login_attempts","cmd_count","classification","risk_score","country","city","lat","lon"]

def _df(s): return pd.DataFrame(s, columns=_C) if s else pd.DataFrame(columns=_C)

def classification_donut(by_class):
    if not by_class: by_class = [("No Data", 1)]
    labels=[r[0] for r in by_class]; values=[r[1] for r in by_class]
    colors=[NEON.get(l,"#556677") for l in labels]
    fig = go.Figure(go.Pie(labels=labels, values=values,
        marker=dict(colors=colors, line=dict(color="#000", width=3)),
        hole=0.62, textinfo="percent", textfont=dict(size=11, color="#fff"),
        pull=[0.04]*len(labels)))
    total=sum(values)
    fig.add_annotation(text=f"<b>{total}</b><br><span style='font-size:9px'>TOTAL</span>",
        x=0.5,y=0.5,showarrow=False,font=dict(size=20,color="#fff"))
    fig.update_layout(**BL, showlegend=True,
        legend=dict(orientation="v",yanchor="middle",y=0.5,xanchor="left",x=1.01,
                    font=dict(size=10),bgcolor="rgba(0,0,0,0)"),
        title=dict(text="⚠ CLASSIFICATION",font=dict(size=11,color="#00cfff"),x=0),height=230)
    return fig

def attack_timeline(sessions):
    if not sessions:
        fig=go.Figure(); fig.update_layout(**BL,title="ATTACK TIMELINE"); return fig
    df=_df(sessions); df["started_at"]=pd.to_datetime(df["started_at"],errors="coerce")
    df=df.dropna(subset=["started_at"]); df["b"]=df["started_at"].dt.floor("15min")
    tl=df.groupby("b").size().reset_index(name="c")
    fig=go.Figure()
    fig.add_trace(go.Scatter(x=tl["b"],y=tl["c"],mode="lines",
        line=dict(color="rgba(0,207,255,0.1)",width=12),showlegend=False,hoverinfo="skip"))
    fig.add_trace(go.Scatter(x=tl["b"],y=tl["c"],mode="lines+markers",name="Attacks",
        line=dict(color="#00cfff",width=2),marker=dict(color="#fff",size=5,line=dict(color="#00cfff",width=2)),
        fill="tozeroy",fillcolor="rgba(0,207,255,0.05)",
        hovertemplate="<b>%{x}</b><br>Attacks: %{y}<extra></extra>"))
    fig.update_layout(**BL,
        xaxis=dict(gridcolor=GC,tickformat="%H:%M",tickfont=dict(size=9)),
        yaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        title=dict(text="📈 ATTACK TIMELINE",font=dict(size=11,color="#00cfff"),x=0),
        showlegend=False,height=230)
    return fig

def risk_gauge(avg_risk):
    c="#00ff88" if avg_risk<40 else "#ffbe00" if avg_risk<70 else "#ff3860"
    fig=go.Figure(go.Indicator(mode="gauge+number+delta",value=avg_risk,
        number=dict(font=dict(size=34,color=c)),
        delta=dict(reference=50,increasing=dict(color="#ff3860"),decreasing=dict(color="#00ff88")),
        gauge=dict(axis=dict(range=[0,100],tickcolor="#222",tickfont=dict(color="#335",size=9)),
            bar=dict(color=c,thickness=0.28),bgcolor="#000",bordercolor="#111",borderwidth=1,
            steps=[dict(range=[0,40],color="#001500"),dict(range=[40,70],color="#151000"),
                   dict(range=[70,100],color="#150010")],
            threshold=dict(line=dict(color=c,width=3),thickness=0.75,value=avg_risk)),
        title=dict(text="THREAT LEVEL",font=dict(size=11,color="#556677")),domain=dict(x=[0,1],y=[0,1])))
    fig.update_layout(paper_bgcolor="#000",font=dict(color="#8899aa"),
        margin=dict(l=20,r=20,t=60,b=10),height=210)
    return fig

def service_radar(sessions):
    df=_df(sessions); svcs=["SSH","HTTP","FTP","BAIT"]
    counts=[len(df[df["service"]==s]) for s in svcs]
    fig=go.Figure(go.Scatterpolar(r=counts+[counts[0]],theta=svcs+[svcs[0]],fill="toself",
        fillcolor="rgba(0,207,255,0.06)",line=dict(color="#00cfff",width=2),
        marker=dict(color="#00cfff",size=6)))
    fig.update_layout(paper_bgcolor="#000",
        polar=dict(bgcolor="#000",
            radialaxis=dict(visible=True,gridcolor=GC,linecolor=GC,tickfont=dict(color="#335",size=8),color="#335"),
            angularaxis=dict(gridcolor=GC,linecolor=GC,tickfont=dict(color="#8899aa",size=10))),
        font=dict(color="#8899aa"),margin=dict(l=30,r=30,t=46,b=20),
        title=dict(text="🕸 VECTOR RADAR",font=dict(size=11,color="#00cfff"),x=0),
        height=230,showlegend=False)
    return fig

def risk_histogram(sessions):
    df=_df(sessions)
    if df.empty:
        fig=go.Figure(); fig.update_layout(**BL,title="RISK DIST"); return fig
    fig=go.Figure(go.Histogram(x=df["risk_score"],nbinsx=20,
        marker=dict(color=df["risk_score"].tolist(),
            colorscale=[[0,"#00ff88"],[0.5,"#ffbe00"],[1,"#ff3860"]],
            line=dict(color="#000",width=0.5),cmin=0,cmax=100)))
    fig.update_layout(**BL,bargap=0.04,
        xaxis=dict(gridcolor=GC,title="Risk",tickfont=dict(size=9)),
        yaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        title=dict(text="📊 RISK DISTRIBUTION",font=dict(size=11,color="#ffbe00"),x=0),height=230)
    return fig

def top_attackers_bar(sessions):
    df=_df(sessions)
    if df.empty:
        fig=go.Figure(); fig.update_layout(**BL,title="TOP ATTACKERS"); return fig
    top=df.groupby("ip").agg(attacks=("service","count"),avg_risk=("risk_score","mean")
        ).sort_values("attacks",ascending=True).tail(8).reset_index()
    colors=["#ff3860" if r>=70 else "#ffbe00" if r>=40 else "#00ff88" for r in top["avg_risk"]]
    fig=go.Figure(go.Bar(x=top["attacks"],y=top["ip"],orientation="h",
        marker=dict(color=colors,line=dict(color="#000",width=0.5)),
        text=[f"risk {r:.0f}" for r in top["avg_risk"]],textposition="outside",
        textfont=dict(size=9,color="#8899aa")))
    fig.update_layout(**BL,
        xaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        yaxis=dict(gridcolor="#000",tickfont=dict(size=9,family="JetBrains Mono")),
        title=dict(text="🎯 TOP IPs",font=dict(size=11,color="#ff3860"),x=0),height=230)
    return fig

def classification_timeline(sessions):
    df=_df(sessions)
    if df.empty:
        fig=go.Figure(); fig.update_layout(**BL,title="CLASS TIMELINE"); return fig
    df["started_at"]=pd.to_datetime(df["started_at"],errors="coerce")
    df=df.dropna(subset=["started_at"]); df["bucket"]=df["started_at"].dt.floor("h")
    fig=go.Figure()
    for cls in ["Bot","Brute Force","Manual Attacker","Scanner"]:
        sub=df[df["classification"]==cls].groupby("bucket").size().reset_index(name="count")
        fig.add_trace(go.Scatter(x=sub["bucket"],y=sub["count"],name=cls,stackgroup="one",
            line=dict(color=NEON.get(cls,"#666"),width=1)))
    fig.update_layout(**BL,
        xaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        yaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        title=dict(text="📉 CLASS BREAKDOWN",font=dict(size=11,color="#bf5fff"),x=0),
        legend=dict(font=dict(size=9),bgcolor="rgba(0,0,0,0)"),height=230)
    return fig

def attack_heatmap(sessions):
    """24h × 7-day heatmap of attack intensity."""
    df=_df(sessions)
    if df.empty:
        fig=go.Figure(); fig.update_layout(**BL,title="ATTACK HEATMAP"); return fig
    df["started_at"]=pd.to_datetime(df["started_at"],errors="coerce")
    df=df.dropna(subset=["started_at"])
    df["hour"]=df["started_at"].dt.hour
    df["dow"]=df["started_at"].dt.day_name().str[:3]
    days=["Mon","Tue","Wed","Thu","Fri","Sat","Sun"]
    pivot=df.groupby(["dow","hour"]).size().unstack(fill_value=0).reindex(days,fill_value=0)
    z=[]
    for h in range(24):
        col = pivot[h] if h in pivot.columns else pd.Series([0]*len(days), index=days)
        z.append(col.tolist())
    fig=go.Figure(go.Heatmap(z=z,x=days,y=[f"{h:02d}:00" for h in range(24)],
        colorscale=[[0,"#000000"],[0.3,"#001a0d"],[0.6,"#ffbe00"],[1,"#ff3860"]],
        showscale=True,hovertemplate="Day: %{x}<br>Hour: %{y}<br>Attacks: %{z}<extra></extra>"))
    fig.update_layout(**BL,
        xaxis=dict(tickfont=dict(size=10)),yaxis=dict(tickfont=dict(size=8)),
        title=dict(text="🌡 ATTACK HEATMAP (24h × Weekday)",font=dict(size=11,color="#ffbe00"),x=0),
        height=340)
    return fig

def velocity_chart(commands):
    """Attacks-per-minute live velocity chart."""
    if not commands:
        fig=go.Figure(); fig.update_layout(**BL,title="ATTACK VELOCITY"); return fig
    df=pd.DataFrame(commands,columns=["ts","ip","svc","cmd"])
    df["ts"]=pd.to_datetime(df["ts"],errors="coerce")
    df=df.dropna(subset=["ts"]); df["min"]=df["ts"].dt.floor("1min")
    vel=df.groupby("min").size().reset_index(name="apm").tail(30)
    fig=go.Figure()
    fig.add_trace(go.Scatter(x=vel["min"],y=vel["apm"],mode="lines",fill="tozeroy",
        line=dict(color="#ff3860",width=2),fillcolor="rgba(255,56,96,0.06)",
        hovertemplate="%{x|%H:%M} — %{y} cmd/min<extra></extra>"))
    fig.update_layout(**BL,
        xaxis=dict(gridcolor=GC,tickformat="%H:%M",tickfont=dict(size=9)),
        yaxis=dict(gridcolor=GC,title="cmd/min",tickfont=dict(size=9)),
        title=dict(text="⚡ COMMAND VELOCITY",font=dict(size=11,color="#ff3860"),x=0),height=200)
    return fig

def cmd_frequency(commands):
    """Bar chart of most common commands."""
    if not commands:
        fig=go.Figure(); fig.update_layout(**BL,title="CMD FREQUENCY"); return fig
    df=pd.DataFrame(commands,columns=["ts","ip","svc","cmd"])
    # extract base command
    df["base"]=df["cmd"].str.strip().str.split().str[0].str.lower()
    df=df[~df["base"].str.startswith("[")]  # filter [AUTH] etc
    top=df["base"].value_counts().head(12).reset_index()
    top.columns=["cmd","count"]
    colors=["#ff3860" if c in ["wget","curl","chmod","bash","python","nc","rm"]
            else "#00cfff" for c in top["cmd"]]
    fig=go.Figure(go.Bar(x=top["count"],y=top["cmd"],orientation="h",
        marker=dict(color=colors,line=dict(color="#000",width=0.5)),
        text=top["count"],textposition="outside",textfont=dict(size=9,color="#8899aa")))
    fig.update_layout(**BL,
        xaxis=dict(gridcolor=GC,tickfont=dict(size=9)),
        yaxis=dict(gridcolor="#000",tickfont=dict(size=9,family="JetBrains Mono"),autorange="reversed"),
        title=dict(text="🔤 COMMAND FREQUENCY",font=dict(size=11,color="#00cfff"),x=0),height=300)
    return fig
