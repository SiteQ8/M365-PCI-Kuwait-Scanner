# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> M365-PCI-Kuwait-Scanner

<!-- film -->
![Ten seconds of a script that reads five invented files, finds three card numbers and hides the middle of each](about/flow.gif)

Finds card numbers and Kuwaiti IBANs forgotten inside files.

**[How it works](https://github.3li.info/m365-pci-kuwait-scanner/)** | [بالعربية](#بالعربية)
<!-- /film -->

A detector in Python for card data that ended up in the wrong file: card numbers, the magnetic stripe, the code on the back, the name on the card, and the Kuwaiti IBAN beside them. It is made to stand behind Microsoft 365, so it asks for files by SharePoint site, OneDrive, mailbox and team.

It finds the data. It does not sign in to your tenant: that part is a small class of your own, described below.

## Try it on a folder

With Python 3.7 or later:

```bash
git clone https://github.com/SiteQ8/M365-PCI-Kuwait-Scanner.git
cd M365-PCI-Kuwait-Scanner
pip install -r requirements.txt
python examples/folder.py
```

```
CRITICAL  refund-request.txt  credit_card_number   4242********4242
HIGH      refund-request.txt  kuwait_banking_data  KW00**********************0000
CRITICAL  refund-request.txt  cvv_near_card
HIGH      refund-request.txt  cardholder_data
CRITICAL  terminal-log.txt    credit_card_number   4242********4242
CRITICAL  terminal-log.txt    track_data

3 files, 6 findings, risk 100 of 100
```

The three files are in `examples/files`, and every number in them is a test number or made up. Give the script a folder of your own as its argument.

## What it looks for

| What | How it is recognised | Level | PCI DSS 4.0.1 |
|---|---|---|---|
| Card number | The first digits, the length and the check digit of Visa, Mastercard, American Express, Discover, Diners and JCB, in one run or in groups | critical | 3.5.1 |
| Magnetic stripe | The marks that open and close tracks 1, 2 and 3 | critical | 3.3.1.1 |
| Code on the back | Three or four digits within a hundred characters of a card number | critical | 3.3.1.2 |
| Name and address | The words after `name on card`, `card holder` or `billing address` | high | 3.2.1 |
| Kuwaiti IBAN | `KW` and twenty-eight characters, with or without spaces | high | |
| Local cards | Sixteen digits that begin with a prefix on your list | critical | |

Six well-known test numbers, such as 4111 1111 1111 1111, are passed over.

The stripe and the code on the back may not be kept after the payment is authorised, not even encrypted, so those two come before everything else. The one exception is a company that issues cards and needs them for that.

## Connect it to Microsoft 365

Write a class with these methods and hand it to `scan_all_locations`. Each one is `async`. You need only those for the places you scan.

| Method | Called for | Returns | Permission in Microsoft Graph |
|---|---|---|---|
| `get_sharepoint_files(path)` | `sharepoint_site` | A list of files | `Sites.Read.All`, or `Sites.Selected` for chosen sites |
| `get_onedrive_files(path)` | `onedrive` | A list of files | `Files.Read.All` |
| `get_teams_files(path)` | `teams_files` | A list of files | `Files.Read.All` |
| `get_email_attachments(path)` | `exchange_mailbox` | A list of files | `Mail.Read` |
| `get_file_content(file)` | each file | Its text | the same as above |

A file is a dictionary with `name`, `id` and `size`. Text, log, CSV, HTML, XML, JSON, PDF and Office files up to 100 MB are opened, and your class turns them into text.

```python
import asyncio
from card_data_detector import CardDataDetector

places = [
    {'type': 'sharepoint_site', 'path': 'Finance'},
    {'type': 'exchange_mailbox', 'path': 'refunds@bank.example'},
]
result = asyncio.run(CardDataDetector({}).scan_all_locations(YourConnector(), places))
```

[examples/folder.py](examples/folder.py) is the shortest class that works.

These are application permissions, and they let a program read other people's files and mail. Give it chosen sites with `Sites.Selected`, and chosen mailboxes with [role-based access control for applications](https://learn.microsoft.com/exchange/permissions-exo/application-rbac) in Exchange Online, instead of all of them. Sign in with a certificate rather than a client secret, and take the permission back when the scan is over.

## What comes back

| Part | Holds |
|---|---|
| `summary` | How many places and files were read, how many findings there are, and the places with critical ones |
| `findings` | For each one its type, level, file, place in the text, the number with stars in the middle, and the words around it with every digit hidden |
| `patterns_detected` | How many of each type |
| `risk_assessment` | A score up to 100 and what to do first. A critical finding counts 25, and stripes, codes and Kuwaiti numbers add to it |

## Limits

- It reads text. Pictures, scans and locked files stay unread.
- A year, or an amount without decimals, near a card looks like its code. Look before you report it.
- One long number in ten passes the check digit by chance, so an order number that begins with 4 can appear.
- The prefixes of local cards in the code are examples, and the check digits of an IBAN are not worked out.
- A clean result is not a PCI DSS assessment. That is the work of a qualified assessor.

Run `python -m unittest` after a change. To look for card numbers in the logs of Defender instead of in files, use [m365-pci-pan-hunt](https://github.com/SiteQ8/m365-pci-pan-hunt). The hunting queries that were kept here are in [M365-Defender-Hunting](https://github.com/SiteQ8/M365-Defender-Hunting).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

How a card number is told from other numbers, and why a report hides it, is in chapter 10 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). What may not be kept after a payment is in chapter 17.

M365-PCI-Kuwait-Scanner is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
يجد أرقام البطاقات وأرقام الآيبان الكويتية المنسية داخل الملفات.

**[شرحها](https://github.3li.info/m365-pci-kuwait-scanner/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

كيف يعرف رقم البطاقة بين الأرقام ولماذا يخفيه التقرير في الفصل 11 من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، وما لا يجوز حفظه بعد الدفع في الفصل 4.

&rlm;M365-PCI-Kuwait-Scanner من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
