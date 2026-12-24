import sys
from pathlib import Path
import streamlit as st
import pandas as pd
import altair as alt

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))

from analyzer import analyze_email

st.set_page_config(
    page_title="Phishing Threat Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Phishing Threat Monitor")
st.caption("SOC Email Security Investigation | Offline Training Lab")

results = [
    analyze_email(p)
    for p in sorted((BASE / "samples").glob("*.eml"))
]

if not results:
    st.warning("No email samples found.")
    st.stop()

df = pd.DataFrame(results)

c1, c2, c3, c4 = st.columns(4)

c1.metric("Emails Analyzed", len(df))
c2.metric("High Risk", int((df.risk == "HIGH").sum()))
c3.metric("Review Required", int((df.risk == "REVIEW").sum()))
c4.metric("Low Risk", int((df.risk == "LOW").sum()))

st.divider()

left, right = st.columns(2)

colors = alt.Scale(
    domain=["HIGH", "REVIEW", "LOW"],
    range=["#dc2626", "#f59e0b", "#16a34a"]
)

with left:
    st.subheader("Email Risk Scores")

    chart = alt.Chart(df).mark_bar().encode(
        x="file:N",
        y=alt.Y("score:Q", scale=alt.Scale(domain=[0, 100])),
        color=alt.Color("risk:N", scale=colors),
        tooltip=["file", "score", "risk"]
    )

    st.altair_chart(chart, width="stretch")

with right:
    st.subheader("Risk Distribution")

    counts = df.groupby("risk").size().reset_index(name="Count")

    pie = alt.Chart(counts).mark_arc(innerRadius=65).encode(
        theta="Count:Q",
        color=alt.Color("risk:N", scale=colors),
        tooltip=["risk", "Count"]
    )

    st.altair_chart(pie, width="stretch")

st.sidebar.header("Email Investigation")

selected = st.sidebar.selectbox(
    "Select Email",
    df["file"].tolist()
)

email = next(r for r in results if r["file"] == selected)

st.subheader("Authentication Analysis")

a, b, c = st.columns(3)
a.metric("SPF", email["spf"].upper())
b.metric("DKIM", email["dkim"].upper())
c.metric("DMARC", email["dmarc"].upper())

st.subheader("Email Investigation Details")

st.write("Subject:", email["subject"])
st.write("Sender:", email["sender"])
st.write("Risk Score:", email["score"])
st.write("Classification:", email["risk"])

st.subheader("Detection Indicators")

if email["indicators"]:
    for indicator in email["indicators"]:
        st.warning(indicator)
else:
    st.info("No scored indicators found.")

st.subheader("Extracted URLs and Domains")

for url in email["urls"]:
    st.code(url.replace("http", "hxxp", 1).replace(".", "[.]"))

for domain in email["domains"]:
    st.code(domain.replace(".", "[.]"))

if not email["urls"]:
    st.info("No URLs found.")

st.subheader("Email Analysis Summary")

st.dataframe(
    df[["file", "spf", "dkim", "dmarc", "score", "risk"]],
    width="stretch",
    hide_index=True
)

st.download_button(
    "Download Analysis Report",
    df.to_csv(index=False),
    file_name="phishing_report.csv",
    mime="text/csv"
)

st.info(
    "Synthetic training emails only. Authentication headers "
    "are not independently verified. Risk classifications "
    "are heuristic and do not confirm phishing."
)

st.caption("Developed by Shailesh Ghangare | Cybersecurity Portfolio")