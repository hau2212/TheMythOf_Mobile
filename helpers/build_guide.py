#!/usr/bin/env python3
"""build_guide.py - chép nội dung docs/help.json vào docs/guide.html (giữa <!--HELP--> và <!--/HELP-->).
Sửa phần giải thích ở docs/help.json rồi chạy: python helpers/build_guide.py"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    with open(os.path.join(ROOT, 'docs', 'help.json'), encoding='utf-8') as f:
        data = json.load(f)
    blob = json.dumps(data, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')
    p = os.path.join(ROOT, 'docs', 'guide.html')
    with open(p, encoding='utf-8') as f:
        html = f.read()
    new = '<!--HELP--><script id="helpdata" type="application/json">%s</script><!--/HELP-->' % blob
    out, n = re.subn(r'<!--HELP-->.*?<!--/HELP-->', lambda m: new, html, flags=re.S)
    if n != 1:
        print('[!] Không thấy đúng 1 cặp <!--HELP--> ... <!--/HELP--> trong docs/guide.html')
        return 1
    with open(p, 'w', encoding='utf-8', newline='\n') as f:
        f.write(out)
    print('[+] docs/guide.html: đã chép %d mục menu, %d giai đoạn, %d tình huống lỗi'
          % (len(data.get('actions', {})), len(data.get('stages', {})), len(data.get('problems', []))))
    return 0


if __name__ == '__main__':
    sys.exit(main())
