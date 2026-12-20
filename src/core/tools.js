// Registry of well-known external security tools that specter can detect, help
// install, and run as passthrough commands. specter ships none of these — it
// integrates whatever the user has installed on their own machine.

export const TOOLS = [
  { key: 'nmap', bin: 'nmap', cat: 'Scanning', intrusive: true, desc: 'Network/port scanner and service detection',
    install: { apt: 'nmap', dnf: 'nmap', pacman: 'nmap', brew: 'nmap', winget: 'Insecure.Nmap', choco: 'nmap' }, home: 'https://nmap.org' },
  { key: 'masscan', bin: 'masscan', cat: 'Scanning', intrusive: true, desc: 'Fast Internet-scale port scanner',
    install: { apt: 'masscan', dnf: 'masscan', pacman: 'masscan', brew: 'masscan' }, home: 'https://github.com/robertdavidgraham/masscan' },
  { key: 'naabu', bin: 'naabu', cat: 'Scanning', intrusive: true, desc: 'Fast port scanner (ProjectDiscovery)',
    install: { go: 'github.com/projectdiscovery/naabu/v2/cmd/naabu@latest', brew: 'naabu' }, home: 'https://github.com/projectdiscovery/naabu' },
  { key: 'subfinder', bin: 'subfinder', cat: 'OSINT', intrusive: false, desc: 'Passive subdomain discovery',
    install: { go: 'github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest', brew: 'subfinder' }, home: 'https://github.com/projectdiscovery/subfinder' },
  { key: 'amass', bin: 'amass', cat: 'OSINT', intrusive: false, desc: 'In-depth attack-surface / subdomain mapping',
    install: { brew: 'amass', go: 'github.com/owasp-amass/amass/v4/...@master' }, home: 'https://github.com/owasp-amass/amass' },
  { key: 'httpx', bin: 'httpx', cat: 'Recon', intrusive: true, desc: 'Fast HTTP probing and tech detection',
    install: { go: 'github.com/projectdiscovery/httpx/cmd/httpx@latest', brew: 'httpx' }, home: 'https://github.com/projectdiscovery/httpx' },
  { key: 'dnsx', bin: 'dnsx', cat: 'OSINT', intrusive: false, desc: 'Fast DNS toolkit / resolver',
    install: { go: 'github.com/projectdiscovery/dnsx/cmd/dnsx@latest', brew: 'dnsx' }, home: 'https://github.com/projectdiscovery/dnsx' },
  { key: 'nuclei', bin: 'nuclei', cat: 'Scanning', intrusive: true, desc: 'Template-based vulnerability scanner',
    install: { go: 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest', brew: 'nuclei' }, home: 'https://github.com/projectdiscovery/nuclei' },
  { key: 'katana', bin: 'katana', cat: 'Recon', intrusive: true, desc: 'Next-generation web crawler',
    install: { go: 'github.com/projectdiscovery/katana/cmd/katana@latest', brew: 'katana' }, home: 'https://github.com/projectdiscovery/katana' },
  { key: 'ffuf', bin: 'ffuf', cat: 'Recon', intrusive: true, desc: 'Fast web fuzzer / content discovery',
    install: { go: 'github.com/ffuf/ffuf/v2@latest', apt: 'ffuf', brew: 'ffuf' }, home: 'https://github.com/ffuf/ffuf' },
  { key: 'gobuster', bin: 'gobuster', cat: 'Recon', intrusive: true, desc: 'Directory/DNS/vhost brute-forcer',
    install: { apt: 'gobuster', brew: 'gobuster', go: 'github.com/OJ/gobuster/v3@latest' }, home: 'https://github.com/OJ/gobuster' },
  { key: 'whatweb', bin: 'whatweb', cat: 'Recon', intrusive: true, desc: 'Web technology fingerprinter',
    install: { apt: 'whatweb', brew: 'whatweb' }, home: 'https://github.com/urbanadventurer/WhatWeb' },
  { key: 'nikto', bin: 'nikto', cat: 'Scanning', intrusive: true, desc: 'Web server vulnerability scanner',
    install: { apt: 'nikto', brew: 'nikto' }, home: 'https://github.com/sullo/nikto' },
  { key: 'sslscan', bin: 'sslscan', cat: 'Defense', intrusive: false, desc: 'TLS/SSL configuration scanner',
    install: { apt: 'sslscan', dnf: 'sslscan', brew: 'sslscan' }, home: 'https://github.com/rbsec/sslscan' },
  { key: 'testssl', bin: 'testssl.sh', cat: 'Defense', intrusive: false, desc: 'Thorough TLS/SSL tester',
    install: { brew: 'testssl', apt: 'testssl.sh' }, home: 'https://testssl.sh' },
  { key: 'wafw00f', bin: 'wafw00f', cat: 'Recon', intrusive: false, desc: 'Identify and fingerprint WAFs',
    install: { apt: 'wafw00f', pip: 'wafw00f', brew: 'wafw00f' }, home: 'https://github.com/EnableSecurity/wafw00f' },
];

export const TOOL_BY_KEY = Object.fromEntries(TOOLS.map((t) => [t.key, t]));

const MANAGERS = [
  { bin: 'apt', key: 'apt', cmd: (pkg) => ['sudo', 'apt', 'install', '-y', pkg] },
  { bin: 'dnf', key: 'dnf', cmd: (pkg) => ['sudo', 'dnf', 'install', '-y', pkg] },
  { bin: 'pacman', key: 'pacman', cmd: (pkg) => ['sudo', 'pacman', '-S', '--noconfirm', pkg] },
  { bin: 'brew', key: 'brew', cmd: (pkg) => ['brew', 'install', pkg] },
  { bin: 'winget', key: 'winget', cmd: (pkg) => ['winget', 'install', '-e', '--id', pkg] },
  { bin: 'choco', key: 'choco', cmd: (pkg) => ['choco', 'install', '-y', pkg] },
  { bin: 'go', key: 'go', cmd: (pkg) => ['go', 'install', pkg] },
  { bin: 'pip', key: 'pip', cmd: (pkg) => ['pip', 'install', pkg] },
];

export { MANAGERS };
