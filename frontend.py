import os
import requests
import streamlit as st

API_URL = os.getenv("BACKEND_API_URL", "http://127.0.0.1:8000/predict")

st.set_page_config(page_title="AI Phishing Link & Scam Shield", layout="centered")
st.title("AI Phishing Link & Scam Shield")
st.caption("Paste any suspicious SMS, WhatsApp forward, or link to inspect it safely before clicking.")

text = st.text_area(
    "Suspicious Message or URL:",
    height=110,
    placeholder="e.g., URGENT: Your bank KYC expires today! Update now: http://verify-account-bank.xyz/kyc",
)

if st.button("Scan Link", type="primary", use_container_width=True):
    if not text.strip():
        st.warning("Paste a link or message first.")
    else:
        with st.spinner("Unmasking redirects and checking URL patterns..."):
            try:
                res = requests.post(API_URL, json={"text": text}, timeout=25)
                if res.status_code == 400:
                    st.warning(res.json()["detail"])
                else:
                    res.raise_for_status()
                    data = res.json()
                    if data["risk_percent"] >= 50:
                        st.error(f"### {data['verdict']} ({data['risk_percent']}% Risk)")
                    else:
                        st.success(f"### {data['verdict']} ({data['risk_percent']}% Risk)")

                    st.markdown(f"**Unmasked URL:** `{data['unmasked_url']}`")
                    st.info(data["advice"])
                    for f in data["flags"]:
                        st.markdown(f"- {f}")
            except requests.exceptions.RequestException as e:
                st.error(f"Backend waking up or unreachable—wait 30 seconds and retry.\n\nDetails: {e}")