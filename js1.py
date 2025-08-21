import subprocess
import re
from collections import Counter
from html import escape
import socket
import csv
import requests

# === Keywords ===
HIGH_KEYWORDS = [
    "password","passwd","pwd","secret","credentials","login","token","auth","authorization",
    "bearer","jwt","accesskey","secretkey","client_secret","api_key","apikey",
    "session","sessionid","session_token","cookie","csrf","xsrf","ssh_key","rsa_key",
    "jwt_secret","api_secret","refresh_token"
]

MEDIUM_KEYWORDS = [
    "admin","root","internal","debug","config","environment","env","key","private",
    "db_password","db_user","connection_string","oauth","secret_token","encryption","crypt",
    "vault","gcp_key","azure_key","client_id"
]

LOW_KEYWORDS = [
    "user","username","passphrase","config_dev","auth_token","token_id","pass","secret_key"
]

# === Helper Functions ===
def run_command(cmd):
    try:
        result = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.DEVNULL)
        return result.strip().split("\n")
    except subprocess.CalledProcessError:
        return []

def gather_js_files(domain):
    print(f"[🔎] Gathering JS URLs for {domain} ...")
    urls = set()
    urls.update(run_command(f"waybackurls {domain}"))
    urls.update(run_command(f"gau {domain}"))
    urls.update(run_command(f"katana -u {domain}"))
    js_files = sorted(set([u for u in urls if u.endswith(".js")]))
    print(f"[✔] Found {len(js_files)} JS files")
    return js_files

def gather_subdomains(domain):
    print(f"[🔎] Gathering subdomains for {domain} ...")
    subs = set()
    subs.update(run_command(f"waybackurls {domain}"))
    subs.update(run_command(f"gau {domain}"))
    subs.update(run_command(f"katana -u {domain}"))
    unique_subs = sorted(set([line.split('/')[2] for line in subs if line.startswith("http")]))
    print(f"[✔] Found {len(unique_subs)} subdomains")
    return unique_subs

def resolve_ips(subdomains):
    print(f"[🔎] Resolving IPs for subdomains ...")
    sub_ips = {}
    for sub in subdomains:
        try:
            ip = socket.gethostbyname(sub)
            sub_ips[sub] = ip
        except Exception:
            sub_ips[sub] = "Unresolved"
    return sub_ips

def analyze_js_files(js_files, extra_keywords):
    findings = {}
    all_hits = []

    for js in js_files:
        try:
            content = run_command(f"curl -s {js}")
            if not content:
                continue
            for line in content:
                for word in HIGH_KEYWORDS:
                    if re.search(word, line, re.IGNORECASE):
                        findings.setdefault(js, []).append((line.strip(), word, "high"))
                        all_hits.append(word.lower())
                for word in MEDIUM_KEYWORDS:
                    if re.search(word, line, re.IGNORECASE):
                        findings.setdefault(js, []).append((line.strip(), word, "medium"))
                        all_hits.append(word.lower())
                for word in LOW_KEYWORDS:
                    if re.search(word, line, re.IGNORECASE):
                        findings.setdefault(js, []).append((line.strip(), word, "low"))
                        all_hits.append(word.lower())
                for word in extra_keywords:
                    if re.search(word, line, re.IGNORECASE):
                        findings.setdefault(js, []).append((line.strip(), word, "extra"))
                        all_hits.append(word.lower())
        except Exception:
            continue
    return findings, all_hits

def save_csv(domain, findings, sub_ips):
    csv_filename = f"{domain.replace('.', '_')}_report.csv"
    with open(csv_filename, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["Type", "Target", "Line/Info", "Keyword/Severity"])
        for js, lines in findings.items():
            for line, word, severity in lines:
                writer.writerow(["JS File", js, line, f"{word} ({severity})"])
        for sub, ip in sub_ips.items():
            writer.writerow(["Subdomain/IP", sub, ip, ""])
    return csv_filename

def save_txt(domain, findings, sub_ips):
    txt_filename = f"{domain.replace('.', '_')}_report.txt"
    with open(txt_filename, "w", encoding="utf-8") as f:
        f.write(f"=== JS Findings ===\n\n")
        for js, lines in findings.items():
            f.write(f"File: {js}\n")
            for line, word, severity in lines:
                f.write(f"[{severity}] {word} -> {line}\n")
            f.write("="*80 + "\n")
        f.write("\n=== Subdomains & IPs ===\n")
        for sub, ip in sub_ips.items():
            f.write(f"{sub} -> {ip}\n")
    return txt_filename

def generate_html_report(domain, findings, all_hits, sub_ips, csv_file, txt_file):
    filename = f"{domain.replace('.', '_')}_report.html"
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>JS Bug Bounty Report - {domain}</title>
<style>
body {{ font-family: Arial,sans-serif; background:#f5f5f5; margin:0; }}
header {{ background:#333; color:#fff; padding:15px; text-align:center; }}
.container {{ display:flex; }}
.sidebar {{ width:300px; background:#222; color:#fff; height:100vh; overflow-y:auto; padding:15px; }}
.sidebar h3 {{ cursor:pointer; padding:5px; border-bottom:1px solid #444; }}
.content {{ flex:1; padding:20px; overflow-x:auto; }}
div.file-section {{ background:#fff; padding:10px; margin-bottom:10px; border-radius:5px; display:none; }}
span.keyword.high {{ color:#8B0000; font-weight:bold; }}
span.keyword.medium {{ color:orange; font-weight:bold; }}
span.keyword.low {{ color:blue; font-weight:bold; }}
span.keyword.extra {{ color:purple; font-weight:bold; }}
input#searchInput, input#keywordFilter {{ width:100%; padding:5px; margin-bottom:10px; border-radius:5px; border:1px solid #ccc; }}
select#filterSeverity, button#highFilter, button#highMediumFilter {{ width:100%; padding:5px; margin-bottom:10px; border-radius:5px; border:1px solid #ccc; }}
.download-buttons {{ margin-bottom:20px; }}
.download-buttons a {{ text-decoration:none; color:#fff; background-color:#444; padding:5px 10px; border-radius:5px; margin-right:5px; }}
button.downloadProtected {{ padding:5px 10px; margin-bottom:5px; background:#007bff; color:#fff; border:none; border-radius:5px; cursor:pointer; }}
button.downloadProtected:hover {{ background:#0056b3; }}
</style>
</head>
<body>
<header>
<h1>JS Bug Bounty Report - {domain}</h1>
<p>Total JS Files with Findings: {len(findings)} | Total Subdomains: {len(sub_ips)}</p>
<p>Top Keywords: {Counter(all_hits).most_common(10)}</p>
</header>
<div class="container">
<div class="sidebar">
<input type="text" id="searchInput" onkeyup="searchFiles()" placeholder="Search text...">
<input type="text" id="keywordFilter" onkeyup="filterByKeyword()" placeholder="Filter by keyword...">
<select id="filterSeverity" onchange="searchFiles()">
<option value="all">All Severities</option>
<option value="high">High</option>
<option value="medium">Medium</option>
<option value="low">Low</option>
<option value="extra">Extra</option>
</select>
<button id="highFilter" onclick="showHighOnly()">Show High Only</button>
<button id="highMediumFilter" onclick="showHighMedium()">Show High + Medium Only</button>
<div class="download-buttons">
<a href="{csv_file}" download>Download CSV</a>
<a href="{txt_file}" download>Download TXT</a>
</div>
<h2>Subdomains & IPs</h2>
<ul>
"""
    for sub, ip in sorted(sub_ips.items()):
        color = "green" if ip != "Unresolved" else "red"
        html_content += f"<li style='color:{color};'>{escape(sub)} - {escape(ip)}</li>\n"

    html_content += "</ul>\n"
    for idx, js in enumerate(findings.keys()):
        html_content += f'<h3 onclick="toggleFile({idx})">{escape(js)}</h3>\n'
    html_content += '</div>\n<div class="content">\n'
    for idx, (js, lines) in enumerate(findings.items()):
        html_content += f'<div class="file-section" id="file{idx}">\n<h2>{escape(js)}</h2>\n'
        html_content += f'<button class="downloadProtected" onclick="downloadProtected(\'{js}\')">Download Protected JS</button>\n'
        for line, word, severity in lines:
            highlighted = re.sub(f"({re.escape(word)})", f'<span class="keyword {severity}">\\1</span>', escape(line), flags=re.IGNORECASE)
            html_content += f"<p>{highlighted}</p>\n"
        html_content += '</div>\n'
    html_content += """
</div>
</div>
<script>
function toggleFile(id){
    var sections=document.querySelectorAll('.file-section');
    sections.forEach(s=>s.style.display='none');
    document.getElementById('file'+id).style.display='block';
}
function searchFiles(){
    var input=document.getElementById('searchInput').value.toLowerCase();
    var sections=document.querySelectorAll('.file-section');
    sections.forEach(function(section){
        var text=section.innerText.toLowerCase();
        var filter=document.getElementById('filterSeverity').value;
        var show=false;
        if(text.includes(input)){
            if(filter==='all'){ show=true; }
            else{
                var keywords=section.getElementsByClassName('keyword');
                for(var i=0;i<keywords.length;i++){
                    if(keywords[i].classList.contains(filter)){ show=true; break; }
                }
            }
        }
        section.style.display=show?'block':'none';
    });
}
function filterByKeyword(){
    var input=document.getElementById('keywordFilter').value.toLowerCase();
    var sections=document.querySelectorAll('.file-section');
    sections.forEach(function(section){
        var keywords=section.getElementsByClassName('keyword');
        var show=false;
        for(var i=0;i<keywords.length;i++){
            if(keywords[i].innerText.toLowerCase().includes(input)){ show=true; break; }
        }
        section.style.display=show?'block':'none';
    });
}
function showHighOnly(){
    var sections=document.querySelectorAll('.file-section');
    sections.forEach(function(section){
        var keywords=section.getElementsByClassName('keyword');
        var show=false;
        for(var i=0;i<keywords.length;i++){ if(keywords[i].classList.contains('high')){ show=true; break; } }
        section.style.display=show?'block':'none';
    });
}
function showHighMedium(){
    var sections=document.querySelectorAll('.file-section');
    sections.forEach(function(section){
        var keywords=section.getElementsByClassName('keyword');
        var show=false;
        for(var i=0;i<keywords.length;i++){
            if(keywords[i].classList.contains('high') || keywords[i].classList.contains('medium')){ show=true; break; }
        }
        section.style.display=show?'block':'none';
    });
}
function downloadProtected(jsUrl){
    var cookie = prompt("Enter session cookie or Bearer token (leave empty if public):");
    var a=document.createElement('a');
    a.href=jsUrl; 
    if(cookie){ a.href=jsUrl+"?token="+cookie; } // Simple demonstration
    a.download=jsUrl.split('/').pop();
    a.click();
}
</script>
</body>
</html>
"""
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"[✔] HTML report saved as {filename}")

# === Main Program ===
def main():
    domain = input("Enter domain: ").strip()
    extra_keywords_input = input("Add extra keywords (comma separated, or leave empty): ").strip()
    extra_keywords = [k.strip() for k in extra_keywords_input.split(",") if k.strip()]

    js_files = gather_js_files(domain)
    subdomains = gather_subdomains(domain)
    sub_ips = resolve_ips(subdomains)
    findings, all_hits = analyze_js_files(js_files, extra_keywords)
    csv_file = save_csv(domain, findings, sub_ips)
    txt_file = save_txt(domain, findings, sub_ips)
    generate_html_report(domain, findings, all_hits, sub_ips, csv_file, txt_file)

if __name__ == "__main__":
    main()
