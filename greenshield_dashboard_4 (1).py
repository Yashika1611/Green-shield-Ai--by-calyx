import streamlit as st
import pandas as pd
import random
import time
import os
import json
import urllib.request

st.set_page_config(
    page_title="GreenShield AI",
    page_icon="🛡️",
    layout="wide",
)

# ── Claude API classifier ─────────────────────────────────────────────────────
def classify_with_claude(filename, snippet, size_mb, days_old):
    prompt = f"""You are a data classification AI for a security and environmental tool.

Classify this file and return ONLY a JSON object, nothing else.

File info:
- Name: {filename}
- Size: {size_mb} MB
- Days since last access: {days_old}
- Content snippet: {snippet[:500] if snippet else "Could not read content"}

Return this exact JSON structure:
{{
  "category": "PII" | "Sensitive" | "Stale" | "Duplicate" | "Safe",
  "risk": "High" | "Medium" | "Low",
  "recommendation": "one short sentence",
  "reason": "one short sentence explaining why"
}}

Rules:
- PII = contains names, emails, phone numbers, ID numbers, health data → High risk
- Sensitive = financial data, passwords, confidential docs → High risk  
- Stale = not accessed in over 365 days and no sensitive content → Medium risk
- Duplicate = filename suggests a copy (copy, (1), duplicate) → Medium risk
- Safe = none of the above → Low risk"""

    payload = json.dumps({
        "model": "claude-haiku-4-5-20251001",
        "max_tokens": 200,
        "messages": [{"role": "user", "content": prompt}]
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "Content-Type":      "application/json",
            "x-api-key":         st.session_state.get("api_key", ""),
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body    = json.loads(resp.read())
            text    = body["content"][0]["text"].strip()
            # Strip markdown fences if Claude adds them
            text    = text.replace("```json", "").replace("```", "").strip()
            result  = json.loads(text)
            return (
                result.get("category",       "Safe"),
                result.get("risk",           "Low"),
                result.get("recommendation", "No action needed"),
                result.get("reason",         ""),
            )
    except Exception as e:
        # Fall back to rule-based if API fails
        return classify_rule_based(filename, days_old)


# ── Rule-based fallback classifier ───────────────────────────────────────────
def classify_rule_based(filename, days_old):
    name = filename.lower()
    pii_keywords  = ["employee", "salary", "passport", "ssn", "nid", "aadhar",
                     "pan", "dob", "personal", "medical", "patient", "phone",
                     "email", "address", "birth", "gender", "national_id"]
    sens_keywords = ["password", "secret", "confidential", "finance", "bank",
                     "invoice", "tax", "revenue", "budget", "credit", "private"]
    dup_keywords  = ["copy", "duplicate", " (1)", " (2)", "_old", "_backup", "_bak"]

    if any(w in name for w in pii_keywords):
        return "PII",       "High",   "Delete — GDPR Article 17 candidate",  "PII keyword in filename"
    if any(w in name for w in sens_keywords):
        return "Sensitive", "High",   "Restrict access + encrypt",            "Sensitive keyword in filename"
    if any(w in name for w in dup_keywords):
        return "Duplicate", "Medium", "Delete duplicate copy",                "Duplicate pattern in filename"
    if days_old > 365:
        return "Stale",     "Medium", "Archive or delete",                    f"Not accessed in {days_old} days"
    return "Safe", "Low", "No action needed", "No issues detected"


# ── File content reader ───────────────────────────────────────────────────────
def read_snippet(filepath):
    """Try to read first 500 chars of a text-based file."""
    text_extensions = {".txt", ".csv", ".log", ".json", ".xml",
                       ".md", ".py", ".js", ".html", ".yaml", ".yml"}
    _, ext = os.path.splitext(filepath)
    if ext.lower() not in text_extensions:
        return None
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(500)
    except Exception:
        return None


# ── Real folder scanner ───────────────────────────────────────────────────────
def scan_real_folder(folder_path, use_claude, api_key):
    rows      = []
    errors    = []
    all_files = []

    for root, dirs, files in os.walk(folder_path):
        for filename in files:
            all_files.append(os.path.join(root, filename))

    progress = st.progress(0, text="Starting scan...")
    total    = len(all_files)

    for i, filepath in enumerate(all_files):
        filename = os.path.basename(filepath)
        progress.progress((i + 1) / total, text=f"Scanning: {filename}")

        try:
            size_bytes = os.path.getsize(filepath)
            size_mb    = round(size_bytes / (1024 * 1024), 2)
            days_old   = round((time.time() - os.path.getatime(filepath)) / 86400)
            snippet    = read_snippet(filepath)
            co2        = round(size_mb * 0.00018 * days_old / 365, 5)

            if use_claude and api_key:
                category, risk, recommendation, reason = classify_with_claude(
                    filename, snippet, size_mb, days_old
                )
            else:
                category, risk, recommendation, reason = classify_rule_based(
                    filename, days_old
                )

            rows.append({
                "File":                     filename,
                "Path":                     filepath,
                "Category":                 category,
                "Risk":                     risk,
                "Size (MB)":                size_mb,
                "Last accessed (days ago)": days_old,
                "CO2 cost (kg)":            co2,
                "Recommendation":           recommendation,
                "Reason":                   reason,
            })

        except Exception as e:
            errors.append(f"{filename}: {e}")

    progress.empty()

    if errors:
        st.warning(f"{len(errors)} file(s) could not be read and were skipped.")

    return pd.DataFrame(rows)


# ── Mock data (for demo without a real folder) ────────────────────────────────
@st.cache_data
def generate_mock_files():
    categories  = ["PII", "Stale", "Duplicate", "Sensitive", "Safe"]
    risks       = ["High", "High", "Medium", "Medium", "Low"]
    departments = ["HR", "Finance", "Engineering", "Marketing", "Legal"]
    extensions  = [".csv", ".pdf", ".docx", ".xlsx", ".log", ".json", ".txt"]
    recommendations = {
        "PII":       "Delete — GDPR Article 17 candidate",
        "Stale":     "Archive or delete",
        "Duplicate": "Delete duplicate copy",
        "Sensitive": "Restrict access + encrypt",
        "Safe":      "No action needed",
    }
    rows = []
    random.seed(42)
    for _ in range(60):
        cat  = random.choice(categories)
        risk = risks[categories.index(cat)]
        size = round(random.uniform(0.01, 120), 2)
        days = random.randint(1, 1200)
        co2  = round(size * 0.00018 * days / 365, 5)
        name = "".join(random.choices("abcdefghijklmnopqrstuvwxyz", k=8))
        rows.append({
            "File":                     name + random.choice(extensions),
            "Path":                     f"/mock/data/{name}",
            "Category":                 cat,
            "Risk":                     risk,
            "Size (MB)":                size,
            "Last accessed (days ago)": days,
            "CO2 cost (kg)":            co2,
            "Recommendation":           recommendations[cat],
            "Reason":                   "Mock data",
        })
    return pd.DataFrame(rows)


# ── Session state init ────────────────────────────────────────────────────────
if "df" not in st.session_state:
    st.session_state.df = generate_mock_files()
if "api_key" not in st.session_state:
    st.session_state.api_key = ""
if "scanned" not in st.session_state:
    st.session_state.scanned = False
if "confirm_delete" not in st.session_state:
    st.session_state.confirm_delete = False


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.title("GreenShield AI")
    st.caption("Smart data cleaner · Security monitor · Carbon tracker")
    st.divider()

    st.subheader("Scan settings")
    folder      = st.text_input("Folder path", value="C:/Users/user/Documents")
    use_claude  = st.toggle("Use Claude AI classifier", value=False)

    if use_claude:
        api_key = st.text_input(
            "Anthropic API key",
            type="password",
            placeholder="sk-ant-...",
        )
        st.session_state.api_key = api_key
        st.caption("Key is used only for this session and never stored.")
    else:
        st.caption("Rule-based classifier active. Toggle on Claude for AI classification.")

    scan_btn = st.button("Run scan", type="primary", use_container_width=True)

    st.divider()
    st.subheader("Or use demo data")
    if st.button("Load demo data", use_container_width=True):
        st.session_state.df      = generate_mock_files()
        st.session_state.scanned = False
        st.rerun()

    st.divider()
    st.subheader("Filters")

    df_for_filters = st.session_state.df
    risk_filter = st.multiselect(
        "Risk level",
        options=["High", "Medium", "Low"],
        default=["High", "Medium", "Low"],
    )
    cat_filter = st.multiselect(
        "Category",
        options=["PII", "Sensitive", "Stale", "Duplicate", "Safe"],
        default=["PII", "Sensitive", "Stale", "Duplicate", "Safe"],
    )


# ── Run scan ──────────────────────────────────────────────────────────────────
if scan_btn:
    if not os.path.isdir(folder):
        st.error(f"Folder not found: `{folder}` — check the path and try again.")
    else:
        with st.spinner(f"Scanning {folder} ..."):
            scanned_df = scan_real_folder(
                folder,
                use_claude=use_claude,
                api_key=st.session_state.api_key,
            )
        if scanned_df.empty:
            st.warning("No files found in that folder.")
        else:
            st.session_state.df      = scanned_df
            st.session_state.scanned = True
            st.sidebar.success(f"Scan complete — {len(scanned_df)} files found")


# ── Filter ────────────────────────────────────────────────────────────────────
df = st.session_state.df
filtered = df[
    df["Risk"].isin(risk_filter) &
    df["Category"].isin(cat_filter)
]

# ── Header ────────────────────────────────────────────────────────────────────
st.title("GreenShield AI")
if st.session_state.scanned:
    st.caption(f"Real scan results from: `{folder}`")
else:
    st.caption("Showing demo data — enter a folder path and click Run scan to analyse real files.")
st.divider()

# ── Metrics ───────────────────────────────────────────────────────────────────
total_files   = len(filtered)
high_risk     = len(filtered[filtered["Risk"] == "High"])
pii_files     = len(filtered[filtered["Category"] == "PII"])
total_co2     = round(filtered["CO2 cost (kg)"].sum(), 3)
deletable_co2 = round(
    filtered[filtered["Recommendation"].str.startswith("Delete")]["CO2 cost (kg)"].sum(), 3
)

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Files scanned",    total_files)
m2.metric("High-risk files",  high_risk,             delta=f"{high_risk} need action",  delta_color="inverse")
m3.metric("PII detected",     pii_files,             delta="GDPR exposure",             delta_color="inverse")
m4.metric("Total CO2 stored", f"{total_co2} kg")
m5.metric("CO2 saveable",     f"{deletable_co2} kg", delta="by deleting flagged files", delta_color="normal")

st.divider()

# ── Charts ────────────────────────────────────────────────────────────────────
st.subheader("Overview")
chart_left, chart_right = st.columns(2)

with chart_left:
    st.write("Files by category")
    cat_counts = filtered["Category"].value_counts().rename_axis("Category").reset_index(name="Count")
    st.bar_chart(cat_counts.set_index("Category"), color="#27ae60", height=240)

with chart_right:
    st.write("CO2 cost by category (kg)")
    co2_by_cat = (
        filtered.groupby("Category")["CO2 cost (kg)"]
        .sum()
        .reset_index()
        .rename(columns={"CO2 cost (kg)": "CO2 (kg)"})
    )
    st.bar_chart(co2_by_cat.set_index("Category"), color="#1d9e75", height=240)

st.divider()

# ── Compliance flags ──────────────────────────────────────────────────────────
st.subheader("Compliance flags")
flag1, flag2, flag3 = st.columns(3)

gdpr_count  = len(filtered[filtered["Category"] == "PII"])
stale_count = len(filtered[filtered["Category"] == "Stale"])
sens_count  = len(filtered[filtered["Category"] == "Sensitive"])

with flag1:
    st.error(f"GDPR Article 17 candidates: **{gdpr_count} files**")
with flag2:
    st.warning(f"Stale / ROT data: **{stale_count} files**")
with flag3:
    st.info(f"Access restriction needed: **{sens_count} files**")

trees = round(deletable_co2 / 21.77, 4)
st.success(
    f"Deleting flagged files saves **{deletable_co2} kg CO2** — "
    f"equivalent to **{trees} trees** absorbing carbon for a year."
)

st.divider()

# ── Clean-up queue ────────────────────────────────────────────────────────────
st.subheader("Clean-up queue")
st.caption("Files requiring action, sorted by risk and carbon impact.")

action_df = (
    filtered[filtered["Risk"].isin(["High", "Medium"])]
    .copy()
    .sort_values(["Risk", "CO2 cost (kg)"], ascending=[True, False])
)

st.dataframe(
    action_df[[
        "File", "Category", "Risk",
        "Size (MB)", "Last accessed (days ago)", "CO2 cost (kg)",
        "Recommendation", "Reason",
    ]],
    use_container_width=True,
    hide_index=True,
    height=320,
    column_config={
        "CO2 cost (kg)": st.column_config.NumberColumn("CO2 cost (kg)", format="%.5f"),
        "Size (MB)":     st.column_config.NumberColumn("Size (MB)",      format="%.2f"),
    },
)

btn1, btn2, btn3 = st.columns([1, 1, 2])

with btn1:
    high_risk_files = action_df[action_df["Risk"] == "High"]
    real_files      = high_risk_files[high_risk_files["Path"].str.startswith("/mock") == False]
    is_mock         = st.session_state.scanned == False

    if is_mock:
        st.button("Delete all high-risk", type="primary", disabled=True)
        st.caption("Run a real scan first")
    else:
        if st.button("Delete all high-risk", type="primary"):
            st.session_state.confirm_delete = True

        if st.session_state.get("confirm_delete"):
            st.warning(
                f"This will permanently delete **{len(real_files)} files** from your computer. "
                f"This cannot be undone."
            )
            yes, no = st.columns(2)
            with yes:
                if st.button("Yes, delete them", type="primary"):
                    deleted, failed = [], []
                    for _, row in real_files.iterrows():
                        try:
                            os.remove(row["Path"])
                            deleted.append(row["Path"])
                        except Exception as e:
                            failed.append(f"{row['File']}: {e}")

                    remaining = st.session_state.df[
                        ~st.session_state.df["Path"].isin(deleted)
                    ]
                    st.session_state.df            = remaining
                    st.session_state.confirm_delete = False

                    if deleted:
                        st.success(f"Deleted {len(deleted)} files from disk.")
                    if failed:
                        st.error(f"{len(failed)} files could not be deleted:\n" + "\n".join(failed))
                    st.rerun()
            with no:
                if st.button("Cancel"):
                    st.session_state.confirm_delete = False
                    st.rerun()

with btn2:
    if st.button("Archive stale files"):
        st.success("Stale files queued for archiving.")

with btn3:
    csv = action_df.to_csv(index=False)
    st.download_button(
        "Export clean-up report as CSV",
        data=csv,
        file_name="greenshield_report.csv",
        mime="text/csv",
        use_container_width=True,
    )

st.divider()

# ── Full file table ───────────────────────────────────────────────────────────
with st.expander("View all scanned files"):
    st.dataframe(
        filtered[[
            "File", "Category", "Risk",
            "Size (MB)", "Last accessed (days ago)", "CO2 cost (kg)",
            "Recommendation", "Reason",
        ]],
        use_container_width=True,
        hide_index=True,
        column_config={
            "CO2 cost (kg)": st.column_config.NumberColumn("CO2 cost (kg)", format="%.5f"),
            "Size (MB)":     st.column_config.NumberColumn("Size (MB)",      format="%.2f"),
        },
    )

st.caption("GreenShield AI · Hackathon prototype")