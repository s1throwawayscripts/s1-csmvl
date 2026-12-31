#!/usr/bin/env python3
"""Dump the text of a saved Apple security release page (support.apple.com/en-us/NNNNNN).
Usage: apple_release.py PAGE.html"""
import re,html,sys
t=open(sys.argv[1]).read()
x=html.unescape(re.sub(r'<br\s*/?>','\n',t)); x=re.sub(r'</(p|h2|h3|div|li)>','\n',x); x=re.sub('<[^>]+>','',x)
x=re.sub(r'[ \t]+',' ',x); x=re.sub(r'\n\s*\n+','\n',x)
i=x.find('Released'); j=x.find('Additional recognition'); print(x[i:j if j>0 else i+40000])
