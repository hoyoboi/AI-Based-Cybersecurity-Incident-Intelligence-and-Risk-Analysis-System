"""Streamlit dashboard for defensive cybersecurity incident analysis."""
import json
from pathlib import Path
import pandas as pd
import streamlit as st
try:
    import plotly.express as px
except ImportError:
    px = None
from database import db
from incident_engine.service import import_alerts
from utils.file_validation import parse_upload
from utils.config import DB_PATH, MODEL_INFO_PATH, TIME_WINDOW_MINUTES, CORRELATION_THRESHOLD
from ml.model import train_model, load_model

st.set_page_config(page_title="Incident Intelligence", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
      :root { color-scheme: light; }
      .stApp { background: #f4f7fb; color: #172538; }
      [data-testid="stHeader"] { background: rgba(244,247,251,.92); }
      .block-container { max-width: 1440px; padding-top: 1.5rem; padding-bottom: 3rem; }
      h1, h2, h3, p, label, li, [data-testid="stMarkdownContainer"] { color: #172538; }
      h1 { letter-spacing: -.03em; font-weight: 750; }
      [data-testid="stCaptionContainer"] { color: #52647a; }
      [data-testid="stMetric"] {
        background: #ffffff; border: 1px solid #dce5ef; border-radius: 14px;
        padding: 16px 18px; box-shadow: 0 2px 8px rgba(24,44,72,.05);
      }
      [data-testid="stMetricLabel"] { color: #53657b; font-weight: 600; }
      [data-testid="stMetricValue"] { color: #14233a; font-weight: 750; }
      section[data-testid="stSidebar"] {
        background: #edf3f9; border-right: 1px solid #d8e2ed;
      }
      section[data-testid="stSidebar"] p, section[data-testid="stSidebar"] label { color: #20334b; }
      [data-testid="stDataFrame"] { border: 1px solid #dce5ef; border-radius: 10px; }
      .stButton > button[kind="primary"] { background: #1459c7; border-color: #1459c7; }
      .stButton > button { border-radius: 9px; font-weight: 650; }
      [data-testid="stAlert"] { border-radius: 10px; }
      hr { border-color: #dce5ef; }
    </style>
    """,
    unsafe_allow_html=True,
)
db.initialize_database(DB_PATH)
st.sidebar.title("🛡️ Incident Intelligence")
st.sidebar.caption("Project 2 · Local analysis workspace")
page = st.sidebar.radio(
    "Go to",
    ["Dashboard", "Import Alerts", "Incidents", "Incident Investigation", "Machine Learning", "About"],
)
with st.sidebar:
    st.divider()
    with st.expander("Correlation settings", expanded=False):
        time_window = st.number_input(
            "Time window (minutes)", min_value=1, max_value=1440, value=TIME_WINDOW_MINUTES
        )
        threshold = st.slider(
            "Evidence threshold", min_value=.25, max_value=1.0,
            value=CORRELATION_THRESHOLD, step=.05,
        )
        st.caption("These settings apply to future imports.")

def incidents_df():
    return pd.DataFrame(db.list_incidents(DB_PATH))

def page_heading(title, subtitle):
    st.title(title)
    st.caption(subtitle)

if page=="Dashboard":
    page_heading("Security incident dashboard", "A clear overview of alerts and their related incidents.")
    frame=incidents_df()
    alert_total=db.count_alerts(DB_PATH); total=len(frame)
    st.subheader("Current overview")
    first_row=st.columns(3)
    first_row[0].metric("Alerts",alert_total)
    first_row[1].metric("Incidents",total)
    first_row[2].metric("Critical risk",int((frame["risk_level"]=="CRITICAL").sum()) if total else 0)
    second_row=st.columns(3)
    for col,level in zip(second_row,["HIGH","MEDIUM","LOW"]):
        col.metric(f"{level.title()} risk",int((frame["risk_level"]==level).sum()) if total else 0)
    st.divider()
    left,right=st.columns(2)
    if total:
        with left:
            st.subheader("Risk distribution")
            dist=frame["risk_level"].value_counts().rename_axis("Risk").reset_index(name="Incidents")
            if px:
                fig=px.pie(dist,names="Risk",values="Incidents",hole=.55,color="Risk",
                           color_discrete_map={"CRITICAL":"#c93648","HIGH":"#dd6a23","MEDIUM":"#b77b00","LOW":"#17835b"},
                           template="plotly_white")
                fig.update_layout(margin=dict(t=10,b=10,l=10,r=10),font_color="#20334b")
                st.plotly_chart(fig,use_container_width=True)
            else: st.bar_chart(dist.set_index("Risk"))
        with right:
            st.subheader("Incident categories")
            cats=frame["category"].value_counts().rename_axis("Category").reset_index(name="Incidents")
            if px:
                fig=px.bar(cats,x="Category",y="Incidents",color="Incidents",color_continuous_scale="Teal",template="plotly_white")
                fig.update_layout(margin=dict(t=10,b=10,l=10,r=10),font_color="#20334b")
                st.plotly_chart(fig,use_container_width=True)
            else: st.bar_chart(cats.set_index("Category"))
        frame["day"]=pd.to_datetime(frame["created_at"],utc=True).dt.date
        trend=frame.groupby(["day","risk_level"]).size().reset_index(name="Incidents")
        st.subheader("Incident trend")
        if px:
            fig=px.line(trend,x="day",y="Incidents",color="risk_level",markers=True,template="plotly_white")
            fig.update_layout(margin=dict(t=10,b=10,l=10,r=10),font_color="#20334b")
            st.plotly_chart(fig,use_container_width=True)
        else: st.line_chart(trend.pivot(index="day",columns="risk_level",values="Incidents").fillna(0))
        st.subheader("Recent incidents")
        st.dataframe(frame[["incident_id","category","risk_score","risk_level","alert_count","status","updated_at"]].head(10),use_container_width=True,hide_index=True)
    else:
        st.info("No stored incidents yet. Import the included sample alerts to populate the dashboard.")

elif page=="Import Alerts":
    page_heading("Import alerts", "Add alerts from Project 1 or another detector. Existing history stays in the database.")
    upload=st.file_uploader("Choose alert file",type=["json","csv"])
    with st.expander("Optional field mapping"):
        st.caption("Map Project 1 or custom column names to the standard alert fields. Leave blank to use common aliases.")
        mapping={}
        for field in ["alert_id","alert_type","severity","source_ip","description","detection_method","confidence","first_seen","last_seen","username","destination_port","destination_ip","target","evidence"]:
            mapping[field]=st.text_input(field, key=f"map_{field}") or None
    if upload:
        valid,errors=parse_upload(upload.getvalue(),upload.name,mapping)
        st.write(f"Valid records: **{len(valid)}** · Rejected records: **{len(errors)}**")
        if errors: st.dataframe(pd.DataFrame(errors),use_container_width=True,hide_index=True)
        if valid:
            with st.expander("Preview normalized alerts"): st.dataframe(pd.DataFrame(valid).drop(columns=["evidence","related_event_ids"],errors="ignore"),use_container_width=True,hide_index=True)
        if st.button("Import valid alerts",type="primary",disabled=not valid):
            summary=import_alerts(valid,DB_PATH,int(time_window),float(threshold))
            st.success(f"Imported {summary['imported']} new alerts; ignored {summary['duplicates']} duplicates; generated or updated {summary['incidents_created']} incident(s).")
            st.rerun()
    st.subheader("Demonstration data")
    st.caption("Synthetic alerts are clearly marked and are intended only for a local demonstration.")
    if st.button("Load sample demonstration alerts"):
        sample=Path(__file__).parent/"sample_data"/"sample_alerts.json"
        valid,errors=parse_upload(sample.read_bytes(),sample.name)
        summary=import_alerts(valid,DB_PATH,int(time_window),float(threshold))
        st.success(f"Imported {summary['imported']} sample alert(s), skipped {summary['duplicates']} duplicates, created or updated {summary['incidents_created']} incident(s).")
        st.rerun()

elif page=="Incidents":
    page_heading("Incidents", "Search, filter, prioritize, and update incident status.")
    frame=incidents_df()
    if frame.empty: st.info("No incidents to show."); st.stop()
    search=st.text_input("Search incident ID, category, or explanation")
    cols=st.columns(3)
    risks=cols[0].multiselect("Risk",["CRITICAL","HIGH","MEDIUM","LOW"],default=["CRITICAL","HIGH","MEDIUM","LOW"])
    cats=cols[1].multiselect("Category",sorted(frame["category"].unique()),default=sorted(frame["category"].unique()))
    statuses=cols[2].multiselect("Status",sorted(frame["status"].unique()),default=sorted(frame["status"].unique()))
    frame=frame[frame.risk_level.isin(risks)&frame.category.isin(cats)&frame.status.isin(statuses)]
    if search: frame=frame[frame.apply(lambda r: search.lower() in (r["incident_id"]+r["category"]+r["explanation"]).lower(),axis=1)]
    frame=frame.sort_values("risk_score",ascending=False)
    st.dataframe(frame[["incident_id","category","risk_score","risk_level","alert_count","status","updated_at"]],use_container_width=True,hide_index=True)
    if not frame.empty:
        selected=st.selectbox("Update incident status",frame["incident_id"].tolist())
        status=st.selectbox("New status",["open","investigating","resolved","closed"])
        if st.button("Save status"): db.update_status(DB_PATH,selected,status); st.success("Incident status updated."); st.rerun()

elif page=="Incident Investigation":
    page_heading("Incident investigation", "Review the linked alerts, evidence, score, and suggested defensive steps.")
    frame=incidents_df()
    if frame.empty: st.info("No incidents to investigate."); st.stop()
    selected=st.selectbox("Select incident",frame["incident_id"].tolist())
    incident=db.get_incident(DB_PATH,selected)
    st.subheader(f"{incident['incident_id']} · {incident['category']}")
    c=st.columns(4); c[0].metric("Risk score",f"{incident['risk_score']}/100"); c[1].metric("Risk level",incident["risk_level"]); c[2].metric("Related alerts",len(incident["alerts"])); c[3].metric("Status",incident["status"])
    st.write("**ML classification:**",incident["ml_category"] or "Model unavailable — rule-based category shown")
    st.write("**Model confidence:**",f"{incident['model_confidence']:.1%} (classifier confidence, not attack probability)" if incident["model_confidence"] is not None else "Unavailable")
    st.write("**Explanation:**",incident["explanation"])
    st.subheader("Why this risk score")
    for reason in incident["risk_reasons"]: st.write("• "+reason)
    st.subheader("Defensive recommendations")
    for recommendation in incident["recommendations"]: st.write("• "+recommendation)
    st.subheader("Related alerts and timeline")
    alert_frame=pd.DataFrame(incident["alerts"])
    if not alert_frame.empty:
        st.dataframe(alert_frame[["alert_id","alert_type","severity","source_ip","username","first_seen","correlation_reason","description"]],use_container_width=True,hide_index=True)
        st.write("**Source IPs:**",", ".join(sorted(set(alert_frame["source_ip"].dropna()))))
        for alert in incident["alerts"]:
            with st.expander(f"{alert['first_seen']} · {alert['alert_id']} · Evidence"): st.json(alert["evidence"])

elif page=="Machine Learning":
    page_heading("Machine learning", "Inspect the local classifier and its synthetic-data evaluation.")
    st.warning("The demonstration model trains and evaluates on generated synthetic data. These results do not represent real-world cybersecurity accuracy. Model confidence is not the probability that an attack occurred.")
    loaded=load_model()
    st.metric("Model status","Available" if loaded else "Not trained")
    if MODEL_INFO_PATH.exists():
        info=json.loads(MODEL_INFO_PATH.read_text(encoding="utf-8"))
        st.write(f"Training samples: {info['training_samples']} · Test samples: {info['test_samples']} · Seed: {info['seed']}")
        cols=st.columns(4)
        for col,key in zip(cols,["accuracy","precision_weighted","recall_weighted","f1_weighted"]): col.metric(key.replace("_"," ").title(),f"{info[key]:.3f}")
        labels=info["labels"]; matrix=info["confusion_matrix"]
        st.subheader("Confusion matrix (synthetic test split)")
        st.dataframe(pd.DataFrame(matrix,index=labels,columns=labels),use_container_width=True)
    else: st.info("No training metrics saved yet.")
    if st.button("Train or retrain synthetic demonstration model"):
        with st.spinner("Training reproducible demonstration model..."): _,info=train_model()
        st.success(f"Training complete on synthetic data. Test accuracy: {info['accuracy']:.3f}"); st.rerun()

else:
    page_heading("About this project", "A student prototype for defensive alert correlation and incident prioritization.")
    st.write("This local prototype accepts security alerts, correlates related activity into incidents, applies an explainable risk score, and provides advisory defensive recommendations.")
    st.subheader("Project scope")
    st.write("Built as Project 2, an incident intelligence layer intended to consume structured alerts from Project 1. This folder contains Project 2 only.")
    st.subheader("Risk formula")
    st.write("Project-defined score (0–100) = normalized average severity × 40% (up to 40 points) + alert volume (up to 25) + event frequency (up to 15) + distinct affected targets (up to 10) + correlation strength (up to 10). Bands: 0–30 LOW, 31–60 MEDIUM, 61–80 HIGH, 81–100 CRITICAL. These are project-defined values, not an official standard.")
    st.subheader("Limitations")
    st.write("Synthetic training results do not demonstrate real-world model performance. Correlation uses configurable heuristics and can miss relationships or group coincidental activity. The dashboard is a local student prototype, not a replacement for analyst review, production security controls, or an incident response platform.")
    st.write("See README.md and docs/ for setup, methodology, testing, and integration instructions.")
