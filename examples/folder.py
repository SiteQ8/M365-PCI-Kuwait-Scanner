"""Scans the text files of a folder on this machine.

usage: python examples/folder.py [folder]
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from card_data_detector import CardDataDetector

TEXT = {'.txt', '.log', '.csv', '.tsv', '.html', '.xml', '.json'}


class Folder:
    """The smallest connector there can be: a folder in the place of a SharePoint site."""

    async def get_sharepoint_files(self, path):
        files = sorted(f for f in Path(path).rglob('*') if f.is_file() and f.suffix.lower() in TEXT)
        return [{'name': f.name, 'id': str(f), 'size': f.stat().st_size} for f in files]

    async def get_file_content(self, file):
        return Path(file['id']).read_text(encoding='utf-8', errors='ignore')


folder = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).parent / 'files')
result = asyncio.run(CardDataDetector({}).scan_all_locations(Folder(), [{'type': 'sharepoint_site', 'path': folder}]))

wide = max((len(f['file']) for f in result['findings']), default=0) + 2  # a long file name must not run into the next column
for f in result['findings']:
    print(f"{f['severity']:<10}{f['file']:<{wide}}{f['type']:<21}{f.get('masked_number') or f.get('masked_data') or ''}".rstrip())

risk = result['risk_assessment']
print(f"\n{result['summary']['files_scanned']} files, {risk['total_findings']} findings, risk {risk['risk_score']} of 100")
