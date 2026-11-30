
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from detector import analyze_url


# Page configuration
st.set_page_config(
    page_title="PhishGuard",
    page_icon="🛡️",
    layout="wide"
)

# Application header
st.title("🛡️ PhishGuard")
st.subheader("Phishing URL Detection System")
st.caption("CYS 502 - Network Security | Project 2")

st.divider()

# Sidebar
with st.sidebar:
    st.header("About PhishGuard")

    st.write(
        "PhishGuard is a rule-based phishing detection "
        "tool that analyzes URLs using 10 security indicators."
    )

    st.header("Risk Classification")

    st.success("Low Risk: 0–24")
    st.warning("Medium Risk: 25–49")
    st.error("High Risk: 50–100")

    st.info(
        "URLs are analyzed locally without visiting "
        "the target websites."
    )

    st.caption(
        "Risk scores are heuristic estimates, "
        "not probabilities or guarantees of safety."
    )


# Application tabs
single_tab, bulk_tab, about_tab = st.tabs([
    "🔍 Single URL Analysis",
    "📁 Bulk CSV Analysis",
    "ℹ️ Detection Methodology"
])


# ==========================================
# SINGLE URL ANALYSIS
# ==========================================

with single_tab:

    st.header("Analyze a URL")

    url = st.text_input(
        "Enter the URL you want to analyze:",
        placeholder="https://example.com"
    )

    if st.button("Analyze URL", type="primary"):

        if not url.strip():
            st.warning("Please enter a URL.")

        else:
            try:
                result = analyze_url(url)

                score = result["risk_score"]
                risk = result["risk_level"]
                prediction = result["prediction"]

                st.divider()
                st.subheader("Analysis Results")

                col1, col2, col3 = st.columns(3)

                col1.metric("Risk Score", f"{score}/100")
                col2.metric("Risk Level", risk)
                col3.metric("Prediction", prediction)

                if risk == "High Risk":
                    st.error(
                        "High-risk URL: multiple suspicious "
                        "indicators were detected."
                    )
                    gauge_color = "#dc3545"

                elif risk == "Medium Risk":
                    st.warning(
                        "Medium-risk URL: suspicious "
                        "indicators require further investigation."
                    )
                    gauge_color = "#ffc107"

                else:
                    st.success(
                        "Low-risk URL: limited suspicious "
                        "indicators detected. Safety is not guaranteed."
                    )
                    gauge_color = "#28a745"

                # Risk score gauge
                fig = go.Figure(go.Indicator(
                    mode="gauge+number",
                    value=score,
                    title={"text": "Phishing Risk Score"},
                    gauge={
                        "axis": {"range": [0, 100]},
                        "bar": {"color": gauge_color},
                        "steps": [
                            {
                                "range": [0, 25],
                                "color": "#d4edda"
                            },
                            {
                                "range": [25, 50],
                                "color": "#fff3cd"
                            },
                            {
                                "range": [50, 100],
                                "color": "#f8d7da"
                            }
                        ]
                    }
                ))

                fig.update_layout(height=350)

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                st.subheader("URL Information")

                st.write("**Analyzed URL:**")
                st.code(result["url"], language=None)

                st.write("**Hostname:**")
                st.code(result["hostname"], language=None)

                st.subheader("Detected Security Indicators")

                if result["indicators"]:

                    indicators_df = pd.DataFrame(
                        result["indicators"]
                    )

                    indicators_df.columns = [
                        "Security Indicator",
                        "Risk Points"
                    ]

                    st.dataframe(
                        indicators_df,
                        use_container_width=True,
                        hide_index=True
                    )

                else:
                    st.info(
                        "No suspicious indicators were detected."
                    )

            except ValueError as error:
                st.error(str(error))


# ==========================================
# BULK CSV ANALYSIS
# ==========================================

with bulk_tab:

    st.header("Bulk URL Analysis")

    st.write(
        "Upload a CSV file containing a column named 'url'. "
        "Additional columns, including actual labels, "
        "will be preserved."
    )

    sample_df = pd.DataFrame({
        "url": [
            "https://www.google.com",
            "https://www.microsoft.com",
            "http://192.0.2.10/secure/login/verify"
        ]
    })

    st.download_button(
        label="Download Sample CSV",
        data=sample_df.to_csv(index=False),
        file_name="sample_urls.csv",
        mime="text/csv"
    )

    uploaded_file = st.file_uploader(
        "Upload CSV dataset",
        type=["csv"]
    )

    if uploaded_file is not None:

        try:
            df = pd.read_csv(
                uploaded_file,
                keep_default_na=False
            )

            df.columns = df.columns.str.strip().str.lower()

            if "url" not in df.columns:

                st.error(
                    "The CSV file must contain a column named 'url'."
                )

            elif df.empty:

                st.warning("The uploaded dataset is empty.")

            else:

                st.subheader("Dataset Preview")
                st.dataframe(
                    df.head(10),
                    use_container_width=True
                )

                if st.button(
                    "Analyze Dataset",
                    type="primary"
                ):

                    results = []

                    progress = st.progress(0)

                    for index, row in df.iterrows():

                        output = row.to_dict()

                        try:
                            result = analyze_url(row["url"])

                            output.update({
                                "hostname": result["hostname"],
                                "risk_score": result["risk_score"],
                                "risk_level": result["risk_level"],
                                "prediction": result["prediction"],
                                "indicators": "; ".join(
                                    item["indicator"]
                                    for item in result["indicators"]
                                ),
                                "status": "Analyzed"
                            })

                        except ValueError as error:

                            output.update({
                                "hostname": "",
                                "risk_score": None,
                                "risk_level": "Invalid",
                                "prediction": "Invalid",
                                "indicators": str(error),
                                "status": "Invalid"
                            })

                        results.append(output)

                        progress.progress(
                            (index + 1) / len(df)
                        )

                    results_df = pd.DataFrame(results)

                    st.session_state["results"] = results_df

        except Exception as error:
            st.error(f"Unable to process CSV: {error}")

    if "results" in st.session_state:

        results_df = st.session_state["results"]

        st.divider()
        st.subheader("Dataset Analysis Summary")

        total = len(results_df)

        phishing = (
            results_df["prediction"] == "Phishing"
        ).sum()

        legitimate = (
            results_df["prediction"] == "Legitimate"
        ).sum()

        invalid = (
            results_df["prediction"] == "Invalid"
        ).sum()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total URLs", total)
        c2.metric("Predicted Phishing", phishing)
        c3.metric("Predicted Legitimate", legitimate)
        c4.metric("Invalid URLs", invalid)

        chart_col1, chart_col2 = st.columns(2)

        with chart_col1:

            prediction_counts = (
                results_df["prediction"]
                .value_counts()
                .reset_index()
            )

            prediction_counts.columns = [
                "Prediction", "Count"
            ]

            pie = px.pie(
                prediction_counts,
                names="Prediction",
                values="Count",
                title="Prediction Distribution",
                color="Prediction",
                color_discrete_map={
                    "Phishing": "#dc3545",
                    "Legitimate": "#28a745",
                    "Invalid": "#6c757d"
                }
            )

            st.plotly_chart(
                pie,
                use_container_width=True
            )

        with chart_col2:

            risk_counts = (
                results_df["risk_level"]
                .value_counts()
                .reset_index()
            )

            risk_counts.columns = [
                "Risk Level", "Count"
            ]

            bar = px.bar(
                risk_counts,
                x="Risk Level",
                y="Count",
                color="Risk Level",
                title="Risk Level Distribution",
                color_discrete_map={
                    "Low Risk": "#28a745",
                    "Medium Risk": "#ffc107",
                    "High Risk": "#dc3545",
                    "Invalid": "#6c757d"
                }
            )

            st.plotly_chart(
                bar,
                use_container_width=True
            )

        st.subheader("Detailed Analysis Results")

        st.dataframe(
            results_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            label="Download Analysis Results",
            data=results_df.to_csv(index=False),
            file_name="phishguard_results.csv",
            mime="text/csv",
            type="primary"
        )

        st.caption(
            "These charts show predicted classifications, "
            "not measured detection accuracy."
        )


# ==========================================
# DETECTION METHODOLOGY
# ==========================================

with about_tab:

    st.header("Detection Methodology")

    st.write(
        "PhishGuard extracts lexical features from URLs "
        "and assigns weighted risk points based on "
        "predefined detection rules."
    )

    rules = pd.DataFrame({
        "Detection Rule": [
            "HTTP instead of HTTPS",
            "IP address instead of domain",
            "URL longer than 75 characters",
            "Suspicious keywords",
            "Excessive subdomains",
            "User information in URL",
            "URL shortening service",
            "Hyphens in hostname",
            "URL-encoded characters",
            "Punycode domain"
        ],
        "Risk Points": [
            "15", "25", "10", "5 each (max 20)",
            "15", "20", "15", "10", "10", "20"
        ]
    })

    st.dataframe(
        rules,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Classification Thresholds")

    st.markdown("""
    - **Low Risk (0–24):** Predicted Legitimate
    - **Medium Risk (25–49):** Predicted Phishing
    - **High Risk (50–100):** Predicted Phishing
    """)

    st.subheader("System Limitations")

    st.markdown("""
    - URL-based analysis cannot guarantee website safety.
    - Legitimate URLs may contain suspicious features.
    - Phishing URLs may evade predefined detection rules.
    - Website content and domain reputation are not inspected.
    - Risk weights and thresholds require empirical validation.
    """)

    st.info(
        "The tool is intended for educational and "
        "network security research purposes."
    )


# Footer
st.divider()
st.caption(
    "PhishGuard | CYS 502 Network Security | "
    "Python-Based Phishing Detection Tool"
)
