"""Read only advertised SSTP pairs from the official VPN Gate relay directory."""
from html.parser import HTMLParser
import re, json, datetime
from pathlib import Path
import requests

class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = 0
    def handle_starttag(self, tag, attrs):
        self.hidden += tag in ('script', 'style')
    def handle_endtag(self, tag):
        self.hidden -= tag in ('script', 'style') and self.hidden > 0
    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)

def read_pairs(html):
    parser = Text()
    parser.feed(html)
    names = re.compile(r'SSTP\s+Hostname\s*:\s*((?:vpn[0-9]{1,16}|public-vpn-[0-9-]{1,32})\.opengw\.net)(?::([1-9][0-9]{0,4}))?(?=\s|$)', re.I)
    pairs = {f'{h.lower()}:{p or "443"}' for h,p in names.findall(' '.join(parser.parts)) if int(p or '443') < 65536}
    return sorted(pairs)

if __name__ == '__main__':
    url = 'https://www.vpngate.net/en/'
    page = requests.get(url, timeout=20, allow_redirects=False)
    if page.status_code != 200 or len(page.content) > 5_000_000:
        raise SystemExit(f'Official SSTP directory unavailable (HTTP {page.status_code})')
    pairs = read_pairs(page.text)
    if not 3 <= len(pairs) <= 1000:
        raise SystemExit(f'Unexpected count in official SSTP directory: {len(pairs)}')
    Path('official-sstp.json').write_text(json.dumps({'source':url,'asof':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pairs':pairs}), encoding='utf-8')
    print(f'Official SSTP host/port pairs: {len(pairs)}')
