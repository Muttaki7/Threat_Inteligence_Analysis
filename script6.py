import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter
from wordcloud import WordCloud
import warnings
import os

warnings.filterwarnings("ignore")

# =========================
# SETTINGS
# =========================

sns.set_style("whitegrid")
plt.rcParams["figure.figsize"] = (14, 8)

OUTPUT_DIR = "cybersecurity_analysis_outputs"

os.makedirs(OUTPUT_DIR, exist_ok=True)

# =========================
# LOAD DATA
# =========================

def load_data():

    threat_intel = pd.read_csv(
        r"D:\dataanalysis projecet\Python [roject data set\archive (1)\1_otx_threat_intel.csv"
    )

    cve = pd.read_csv(
        r"D:\dataanalysis projecet\Python [roject data set\archive (1)\2_cve_vulnerabilities.csv"
    )

    domains = pd.read_csv(
        r"D:\dataanalysis projecet\Python [roject data set\archive (1)\3_malicious_domains.csv"
    )

    ips = pd.read_csv(
        r"D:\dataanalysis projecet\Python [roject data set\archive (1)\4_malicious_ips.csv"
    )

    # Convert datetime columns

    for col in ['Created', 'Modified']:
        if col in threat_intel.columns:
            threat_intel[col] = pd.to_datetime(
                threat_intel[col],
                errors='coerce'
            )

    if 'Creation_Date' in domains.columns:
        domains['Creation_Date'] = pd.to_datetime(
            domains['Creation_Date'],
            errors='coerce'
        )

    if 'Last_Analysis_Date' in domains.columns:
        domains['Last_Analysis_Date'] = pd.to_datetime(
            domains['Last_Analysis_Date'],
            unit='s',
            errors='coerce'
        )

    if 'Last_Analysis_Date' in ips.columns:
        ips['Last_Analysis_Date'] = pd.to_datetime(
            ips['Last_Analysis_Date'],
            unit='s',
            errors='coerce'
        )

    return threat_intel, cve, domains, ips

# =========================
# THREAT INTEL ANALYSIS
# =========================

def analyze_threat_intel(df):

    print("=" * 80)
    print("OTX THREAT INTELLIGENCE ANALYSIS")
    print("=" * 80)

    print(f"Total Pulses: {len(df)}")

    if 'Created' in df.columns:
        print(
            f"Date Range: {df['Created'].min()} to {df['Created'].max()}"
        )

    # =========================
    # TAG ANALYSIS
    # =========================

    all_tags = []

    if 'Tags' in df.columns:

        for tags in df['Tags'].dropna():

            if isinstance(tags, str):
                all_tags.extend(
                    [t.strip() for t in tags.split(',')]
                )

        tag_counter = Counter(all_tags).most_common(20)

        print("\nTop Tags:")

        for tag, cnt in tag_counter:
            print(f"{tag}: {cnt}")

        # Wordcloud

        if len(all_tags) > 0:

            wc = WordCloud(
                width=1000,
                height=500,
                background_color='white'
            ).generate(" ".join(all_tags))

            plt.figure(figsize=(14, 6))
            plt.imshow(wc, interpolation='bilinear')
            plt.axis("off")
            plt.title("Threat Tags WordCloud")

            plt.savefig(
                os.path.join(
                    OUTPUT_DIR,
                    "threat_tags_wordcloud.png"
                ),
                dpi=300,
                bbox_inches='tight'
            )

            plt.close()

    # =========================
    # MALWARE ANALYSIS
    # =========================

    if 'Malware_Families' in df.columns:

        malware = []

        for m in df['Malware_Families'].dropna():

            if isinstance(m, str):
                malware.extend(
                    [x.strip() for x in m.split(',')]
                )

        malware_counts = Counter(malware).most_common(15)

        malware_df = pd.DataFrame(
            malware_counts,
            columns=['Malware', 'Count']
        )

        plt.figure(figsize=(12, 6))

        sns.barplot(
            data=malware_df,
            x='Count',
            y='Malware'
        )

        plt.title("Top Malware Families")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "top_malware_families.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # =========================
    # TLP DISTRIBUTION
    # =========================

    if 'TLP' in df.columns:

        tlp_counts = df['TLP'].value_counts()

        plt.figure(figsize=(7, 7))

        tlp_counts.plot(
            kind='pie',
            autopct='%1.1f%%'
        )

        plt.ylabel("")
        plt.title("TLP Distribution")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "tlp_distribution.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # =========================
    # MONTHLY TIMELINE
    # =========================

    if 'Created' in df.columns:

        df['YearMonth'] = df['Created'].dt.to_period('M')

        monthly_counts = df.groupby(
            'YearMonth'
        ).size()

        plt.figure(figsize=(14, 6))

        monthly_counts.plot(
            kind='line',
            marker='o'
        )

        plt.title("Monthly Threat Pulses")
        plt.xlabel("Month")
        plt.ylabel("Pulse Count")

        plt.xticks(rotation=45)

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "threat_pulse_timeline.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

# =========================
# CVE ANALYSIS
# =========================

def analyze_cve(df):

    print("=" * 80)
    print("CVE ANALYSIS")
    print("=" * 80)

    print(f"Total CVEs: {len(df)}")

    # Vendor Analysis

    if 'vendorProject' in df.columns:

        vendor_counts = df[
            'vendorProject'
        ].value_counts().head(15)

        plt.figure(figsize=(12, 6))

        vendor_counts.plot(kind='bar')

        plt.title("Top Vendors")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "top_cve_vendors.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # Monthly Timeline

    if 'dateAdded' in df.columns:

        df['dateAdded'] = pd.to_datetime(
            df['dateAdded']
        )

        df['YearMonth'] = df[
            'dateAdded'
        ].dt.to_period('M')

        monthly = df.groupby(
            'YearMonth'
        ).size()

        plt.figure(figsize=(14, 6))

        monthly.plot(kind='bar')

        plt.title("Monthly CVE Additions")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "cve_monthly_timeline.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

# =========================
# DOMAIN ANALYSIS
# =========================

def analyze_domains(df):

    print("=" * 80)
    print("MALICIOUS DOMAIN ANALYSIS")
    print("=" * 80)

    print(f"Total Domains: {len(df)}")

    # TLD Analysis

    if 'TLD' in df.columns:

        tld_counts = df[
            'TLD'
        ].value_counts().head(15)

        plt.figure(figsize=(12, 6))

        tld_counts.plot(kind='bar')

        plt.title("Top TLDs")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "top_tlds.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # Threat Severity

    if 'Threat_Severity' in df.columns:

        severity = df[
            'Threat_Severity'
        ].value_counts()

        plt.figure(figsize=(7, 7))

        severity.plot(
            kind='pie',
            autopct='%1.1f%%'
        )

        plt.ylabel("")
        plt.title("Domain Threat Severity")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "domain_threat_severity.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # Domain Length

    if 'Domain' in df.columns:

        df['Domain_Length'] = df[
            'Domain'
        ].astype(str).str.len()

        plt.figure(figsize=(12, 6))

        plt.hist(
            df['Domain_Length'],
            bins=30
        )

        plt.title("Domain Length Distribution")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "domain_length_distribution.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

# =========================
# IP ANALYSIS
# =========================

def analyze_ips(df):

    print("=" * 80)
    print("MALICIOUS IP ANALYSIS")
    print("=" * 80)

    print(f"Total IPs: {len(df)}")

    # Country Analysis

    if 'Country' in df.columns:

        country_counts = df[
            'Country'
        ].value_counts().head(15)

        plt.figure(figsize=(12, 6))

        country_counts.plot(kind='bar')

        plt.title(
            "Top Countries Hosting Malicious IPs"
        )

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "malicious_ip_countries.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # Continent Analysis

    if 'Continent' in df.columns:

        continent_counts = df[
            'Continent'
        ].value_counts()

        plt.figure(figsize=(10, 6))

        continent_counts.plot(kind='bar')

        plt.title(
            "Malicious IPs by Continent"
        )

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "ip_continent_distribution.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

    # Severity

    if 'Threat_Severity' in df.columns:

        severity = df[
            'Threat_Severity'
        ].value_counts()

        plt.figure(figsize=(7, 7))

        severity.plot(
            kind='pie',
            autopct='%1.1f%%'
        )

        plt.ylabel("")
        plt.title("IP Threat Severity")

        plt.savefig(
            os.path.join(
                OUTPUT_DIR,
                "ip_threat_severity.png"
            ),
            dpi=300,
            bbox_inches='tight'
        )

        plt.close()

# =========================
# CROSS CORRELATION
# =========================

def cross_correlation(
    threat_df,
    domains_df,
    ips_df
):

    print("=" * 80)
    print("CROSS DATASET CORRELATION")
    print("=" * 80)

    threat_countries = []

    if 'Countries' in threat_df.columns:

        for c in threat_df['Countries'].dropna():

            if isinstance(c, str):

                threat_countries.extend(
                    [x.strip() for x in c.split(',')]
                )

    otx_top = Counter(
        threat_countries
    ).most_common(5)

    ip_top = Counter(
        ips_df['Country']
    ).most_common(5)

    print("\nTop Countries in Threat Intel:")

    print(otx_top)

    print("\nTop Countries in Malicious IPs:")

    print(ip_top)

# =========================
# MAIN
# =========================

def main():

    print("Loading datasets...")

    threat_intel, cve, domains, ips = load_data()

    print("Running Threat Intelligence Analysis...")
    analyze_threat_intel(threat_intel)

    print("Running CVE Analysis...")
    analyze_cve(cve)

    print("Running Domain Analysis...")
    analyze_domains(domains)

    print("Running IP Analysis...")
    analyze_ips(ips)

    print("Running Cross Correlation...")
    cross_correlation(
        threat_intel,
        domains,
        ips
    )

    print("\nAnalysis Complete!")
    print(
        f"All figures saved in folder: {OUTPUT_DIR}"
    )

# =========================
# RUN SCRIPT
# =========================

if __name__ == "__main__":
    main()