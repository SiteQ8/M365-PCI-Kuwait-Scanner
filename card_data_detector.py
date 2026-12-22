"""Finds card data in text: card numbers, track data, card verification codes, names on cards and Kuwaiti IBANs.

The detector does not connect to Microsoft 365 by itself. It is given a connector, an object with five methods that list
files and return their text. examples/folder.py has the smallest one, for a folder on this machine.

Author: Ali AlEnezi, site@hotmail.com
"""

import re
import logging
from collections import Counter
from typing import Dict, Iterator, List, Tuple

import luhn

logger = logging.getLogger(__name__)


class CardDataDetector:
    """Looks for card data in the files that a connector returns."""

    def __init__(self, config: Dict):
        """config may hold scan_settings, with max_file_size_mb (100 when it is left out)."""
        self.config = config
        self._initialize_card_patterns()
        self._initialize_kuwait_patterns()
        self._initialize_sensitive_patterns()

    def _initialize_card_patterns(self):
        """The first digits and the lengths of each brand. A length that comes first is tried first."""
        self.card_patterns = {
            'visa': {'starts': r'4', 'length': [16, 19, 13], 'issuer': 'Visa'},
            'mastercard': {'starts': r'5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720', 'length': [16], 'issuer': 'MasterCard'},
            'amex': {'starts': r'3[47]', 'length': [15], 'issuer': 'American Express'},
            'discover': {'starts': r'6011|64[4-9]|65', 'length': [16], 'issuer': 'Discover'},
            'diners': {'starts': r'3[0689]', 'length': [14], 'issuer': 'Diners Club'},
            'jcb': {'starts': r'352[89]|35[3-8]', 'length': [16], 'issuer': 'JCB'}
        }

        # Three or four digits on their own. They count only near a card number.
        self.cvv_pattern = r'\b[0-9]{3,4}\b'

    def _initialize_kuwait_patterns(self):
        """Local prefixes and the IBAN. The prefixes are examples: put those of your own cards in their place."""
        self.kuwait_patterns = {
            'card_switch': {'starts': r'627780|440621', 'length': 16, 'issuer': 'Demo Card Switch', 'priority': 'CRITICAL'},
            'cbk_bin': {'starts': r'409167|409168|409169|409170', 'length': 16, 'issuer': 'CBK Licensed Bank', 'priority': 'CRITICAL'},
            'kuwait_visa': {'starts': r'427780', 'length': 16, 'issuer': 'Kuwait Visa', 'priority': 'CRITICAL'},
            'kuwait_mastercard': {'starts': r'527780|540962', 'length': 16, 'issuer': 'Kuwait MasterCard', 'priority': 'CRITICAL'},
            'kuwait_iban': {
                'pattern': r'\bKW[0-9]{2} ?[A-Z]{4}(?: ?[0-9A-Z]{4}){5} ?[0-9A-Z]{2}\b',
                'issuer': 'Kuwait IBAN',
                'priority': 'HIGH'
            }
        }

    def _initialize_sensitive_patterns(self):
        """The magnetic stripe, and the words that stand before a name or an address."""
        self.sensitive_patterns = {
            'track_data': {
                'track1': r'%[A-Z][0-9]{1,19}\^[^\^]{2,26}\^[0-9]{4}[0-9]*\?',
                'track2': r';[0-9]{1,19}=[0-9]{4}[0-9]*\?',
                'track3': r';[0-9]{1,104}\?'
            },
            'cardholder_data': {
                'name_on_card': r'(card\s*holder|name\s*on\s*card)[:\s]*([A-Z\s]{2,50})',
                'billing_address': r'(billing\s*address|card\s*address)[:\s]*([A-Z0-9\s,.-]{10,100})'
            }
        }

    async def scan_all_locations(self, m365_connector, sensitive_locations: List[Dict]) -> Dict:
        """Scan every location in the list. Each one has a type (sharepoint_site, onedrive, exchange_mailbox or teams_files) and a path."""
        logger.info(f"Starting card data scan across {len(sensitive_locations)} locations")

        scan_results = {
            'summary': {
                'locations_scanned': 0,
                'files_scanned': 0,
                'card_data_found': 0,
                'critical_findings': 0,
                'high_risk_locations': []
            },
            'findings': [],
            'critical_findings': [],
            'patterns_detected': {},
            'risk_assessment': {}
        }

        for location in sensitive_locations:
            try:
                location_results = await self._scan_location(m365_connector, location)
                scan_results['findings'].extend(location_results['findings'])

                # Update summary statistics
                scan_results['summary']['locations_scanned'] += 1
                scan_results['summary']['files_scanned'] += location_results['files_scanned']

                # Check for critical findings
                critical_findings = [f for f in location_results['findings'] if f['severity'] == 'CRITICAL']
                if critical_findings:
                    scan_results['critical_findings'].extend(critical_findings)
                    scan_results['summary']['high_risk_locations'].append(location['path'])

                logger.debug(f"Scanned location: {location['path']}")

            except Exception as e:
                logger.error(f"Error scanning location {location['path']}: {e}")
                continue

        scan_results['summary']['card_data_found'] = len(scan_results['findings'])
        scan_results['summary']['critical_findings'] = len(scan_results['critical_findings'])

        scan_results['patterns_detected'] = dict(Counter(f['type'] for f in scan_results['findings']))
        scan_results['risk_assessment'] = self._assess_card_data_risk(scan_results)

        logger.info(f"Card data scan completed. Found {scan_results['summary']['card_data_found']} potential card data instances")

        return scan_results

    async def _scan_location(self, m365_connector, location: Dict) -> Dict:
        """Scan a specific location for card data."""
        location_results = {
            'location': location['path'],
            'files_scanned': 0,
            'findings': []
        }

        # Determine scan method based on location type
        if location['type'] == 'sharepoint_site':
            files = await m365_connector.get_sharepoint_files(location['path'])
        elif location['type'] == 'onedrive':
            files = await m365_connector.get_onedrive_files(location['path'])
        elif location['type'] == 'exchange_mailbox':
            files = await m365_connector.get_email_attachments(location['path'])
        elif location['type'] == 'teams_files':
            files = await m365_connector.get_teams_files(location['path'])
        else:
            logger.warning(f"Unknown location type: {location['type']}")
            return location_results

        # Scan each file for card data
        for file_info in files:
            try:
                if self._should_scan_file(file_info):
                    file_content = await m365_connector.get_file_content(file_info)
                    file_findings = await self._scan_file_content(file_content, file_info, location)
                    location_results['findings'].extend(file_findings)
                    location_results['files_scanned'] += 1

            except Exception as e:
                logger.debug(f"Error scanning file {file_info.get('name', 'unknown')}: {e}")
                continue

        return location_results

    def _should_scan_file(self, file_info: Dict) -> bool:
        """Determine if a file should be scanned for card data."""
        # File size limits
        max_size = self.config.get('scan_settings', {}).get('max_file_size_mb', 100) * 1024 * 1024
        if file_info.get('size', 0) > max_size:
            return False

        # File type filters
        scannable_extensions = {
            '.txt', '.log', '.csv', '.tsv', '.xlsx', '.xls', '.docx', '.doc', '.pdf',
            '.pptx', '.ppt', '.html', '.htm', '.xml', '.json'
        }

        file_name = file_info.get('name', '').lower()
        file_extension = '.' + file_name.split('.')[-1] if '.' in file_name else ''

        return file_extension in scannable_extensions

    async def _scan_file_content(self, content: str, file_info: Dict, location: Dict) -> List[Dict]:
        """Scan file content for card data patterns."""
        findings = []

        if not content:
            return findings

        cards = self._detect_card_numbers(content, file_info, location)
        findings.extend(cards)
        local = self._detect_kuwait_patterns(content, file_info, location)
        findings.extend(local)
        findings.extend(self._detect_track_data(content, file_info, location))
        findings.extend(self._detect_cvv_near_cards(content, file_info, location, [c['position'] for c in cards], [f['position'] for f in local]))
        findings.extend(self._detect_cardholder_data(content, file_info, location))

        return findings

    def _numbers(self, content: str, length: int) -> Iterator[Tuple[str, Tuple[int, int]]]:
        """Every number of this many digits, written in one run or in groups with a space or a hyphen between them."""
        for match in re.finditer(r'(?=\b([0-9](?:[ -]?[0-9]){%d})\b)' % (length - 1), content):
            yield re.sub('[ -]', '', match.group(1)), match.span(1)

    def _detect_card_numbers(self, content: str, file_info: Dict, location: Dict) -> List[Dict]:
        """Card numbers with the right beginning, length and check digit."""
        findings = []
        taken = []

        for card_type, info in self.card_patterns.items():
            for length in info['length']:
                for card_number, position in self._numbers(content, length):
                    if not re.match(info['starts'], card_number) or not luhn.verify(card_number):
                        continue
                    if any(position[0] < end and start < position[1] for start, end in taken):
                        continue
                    taken.append(position)
                    if self._is_test_card(card_number):
                        continue
                    findings.append({
                        'type': 'credit_card_number',
                        'card_type': card_type,
                        'issuer': info['issuer'],
                        'severity': 'CRITICAL',
                        'location': location['path'],
                        'file': file_info.get('name', 'unknown'),
                        'file_id': file_info.get('id'),
                        'masked_number': self._mask_card_number(card_number),
                        'position': position,
                        'context': self._get_context(content, position),
                        'pci_requirement': 'REQ-3.5.1',
                        'description': f'{info["issuer"]} card number detected',
                        'remediation': 'Remove or encrypt card data immediately',
                        'risk_factors': self._assess_card_risk_factors(content, position)
                    })

        return findings

    def _detect_kuwait_patterns(self, content: str, file_info: Dict, location: Dict) -> List[Dict]:
        """Numbers with a local prefix, and Kuwaiti IBANs. Neither has its check digits verified."""
        findings = []

        for pattern_name, info in self.kuwait_patterns.items():
            if 'starts' in info:
                matches = [(number, position) for number, position in self._numbers(content, info['length']) if re.match(info['starts'], number)]
            else:
                matches = [(m.group().replace(' ', ''), m.span()) for m in re.finditer(info['pattern'], content, re.IGNORECASE)]

            for value, position in matches:
                findings.append({
                    'type': 'kuwait_banking_data',
                    'pattern_type': pattern_name,
                    'issuer': info['issuer'],
                    'severity': info['priority'],
                    'location': location['path'],
                    'file': file_info.get('name', 'unknown'),
                    'file_id': file_info.get('id'),
                    'masked_data': self._mask_card_number(value),
                    'position': position,
                    'context': self._get_context(content, position),
                    'description': f'{info["issuer"]} data detected',
                    'remediation': 'Secure according to the framework of the Central Bank of Kuwait',
                    'country_risk': True
                })

        return findings

    def _detect_track_data(self, content: str, file_info: Dict, location: Dict) -> List[Dict]:
        """Detect magnetic stripe track data."""
        findings = []

        for track_type, pattern in self.sensitive_patterns['track_data'].items():
            matches = re.finditer(pattern, content)

            for match in matches:
                finding = {
                    'type': 'track_data',
                    'track_type': track_type,
                    'severity': 'CRITICAL',
                    'location': location['path'],
                    'file': file_info.get('name', 'unknown'),
                    'file_id': file_info.get('id'),
                    'position': match.span(),
                    'context': '[TRACK DATA DETECTED - CONTENT HIDDEN]',
                    'pci_requirement': 'REQ-3.3.1.1',
                    'description': f'Magnetic stripe {track_type} data detected',
                    'remediation': 'Immediately remove track data - storage prohibited',
                    'prohibited_data': True
                }
                findings.append(finding)

        return findings

    def _detect_cvv_near_cards(self, content: str, file_info: Dict, location: Dict, cards: List[Tuple[int, int]], others: List[Tuple[int, int]] = ()) -> List[Dict]:
        """Three or four digits within a hundred characters of a card number. A year looks the same.

        others are the numbers already recognised, such as an IBAN. Their groups of four are no code.
        """
        findings = []
        if not cards:
            return findings

        for match in re.finditer(self.cvv_pattern, content):
            start, end = match.span()
            if any(start < taken_end and taken_start < end for taken_start, taken_end in [*cards, *others]):
                continue  # one of the groups of the card number itself, or of an IBAN
            if re.search(r'[0-9][.,]$', content[max(0, start - 2):start]) or re.match(r'[.,][0-9]', content[end:end + 2]):
                continue  # part of an amount: 18.500 dinars, 1,250.000
            if min(min(abs(start - card_end), abs(card_start - end)) for card_start, card_end in cards) > 100:
                continue
            findings.append({
                'type': 'cvv_near_card',
                'severity': 'CRITICAL',
                'location': location['path'],
                'file': file_info.get('name', 'unknown'),
                'file_id': file_info.get('id'),
                'position': match.span(),
                'context': '[POSSIBLE CVV - CONTENT HIDDEN]',
                'pci_requirement': 'REQ-3.3.1.2',
                'description': 'Three or four digits near a card number, possibly its CVV',
                'remediation': 'Remove CVV data - storage prohibited after authorization',
                'prohibited_data': True
            })

        return findings

    def _detect_cardholder_data(self, content: str, file_info: Dict, location: Dict) -> List[Dict]:
        """Detect cardholder names and related data."""
        findings = []

        for data_type, pattern in self.sensitive_patterns['cardholder_data'].items():
            matches = re.finditer(pattern, content, re.IGNORECASE)

            for match in matches:
                finding = {
                    'type': 'cardholder_data',
                    'data_type': data_type,
                    'severity': 'HIGH',
                    'location': location['path'],
                    'file': file_info.get('name', 'unknown'),
                    'file_id': file_info.get('id'),
                    'position': match.span(),
                    'context': self._get_context(content, match.span()),
                    'pci_requirement': 'REQ-3.2.1',
                    'description': f'Cardholder {data_type.replace("_", " ")} detected',
                    'remediation': 'Encrypt or remove cardholder data'
                }
                findings.append(finding)

        return findings

    def _is_test_card(self, card_number: str) -> bool:
        """Six well-known test numbers. They belong to nobody."""
        return card_number in (
            '4111111111111111',  # Visa test
            '4000000000000002',  # Visa test
            '5555555555554444',  # MasterCard test
            '5105105105105100',  # MasterCard test
            '378282246310005',   # Amex test
            '371449635398431',   # Amex test
        )

    def _mask_card_number(self, card_number: str) -> str:
        """The first four and the last four characters, with stars between them."""
        if len(card_number) < 13:
            return '*' * len(card_number)
        return card_number[:4] + '*' * (len(card_number) - 8) + card_number[-4:]

    def _get_context(self, content: str, position: Tuple[int, int], context_size: int = 50) -> str:
        """The words around a match, with a star for every digit so that no number leaves the file."""
        start, end = position
        return re.sub('[0-9]', '*', content[max(0, start - context_size):end + context_size]).strip()

    def _assess_card_risk_factors(self, content: str, position: Tuple[int, int]) -> List[str]:
        """What else stands within two hundred characters of a card number."""
        start, end = position
        around = content[max(0, start - 200):start] + ' | ' + content[end:end + 200]
        risk_factors = []

        if re.search(r'\b[0-9]{3,4}\b', around):
            risk_factors.append('CVV_NEARBY')

        if re.search(r'\b(0[1-9]|1[0-2])[/\-]([0-9]{2}|20[0-9]{2})\b', around):
            risk_factors.append('EXPIRY_DATE_NEARBY')

        if re.search(r'\b(password|pin|secret)\b', around, re.IGNORECASE):
            risk_factors.append('AUTH_DATA_NEARBY')

        if re.search(r'\b(ssn|social security)\b', around, re.IGNORECASE):
            risk_factors.append('SSN_NEARBY')

        return risk_factors

    def _assess_card_data_risk(self, scan_results: Dict) -> Dict:
        """Assess overall risk from card data findings."""
        total_findings = len(scan_results['findings'])
        critical_findings = len(scan_results['critical_findings'])

        # Risk score calculation (0-100)
        base_score = min(100, critical_findings * 25)

        # Risk factors
        risk_factors = []
        if critical_findings > 0:
            risk_factors.append('CARD_DATA_EXPOSED')

        track_data_count = len([f for f in scan_results['findings'] if f['type'] == 'track_data'])
        if track_data_count > 0:
            risk_factors.append('PROHIBITED_DATA_STORED')
            base_score += track_data_count * 10

        cvv_count = len([f for f in scan_results['findings'] if f['type'] == 'cvv_near_card'])
        if cvv_count > 0:
            risk_factors.append('CVV_STORAGE_VIOLATION')
            base_score += cvv_count * 15

        kuwait_data_count = len([f for f in scan_results['findings'] if f['type'] == 'kuwait_banking_data'])
        if kuwait_data_count > 0:
            risk_factors.append('KUWAIT_REGULATORY_VIOLATION')
            base_score += kuwait_data_count * 5

        # Cap at 100
        risk_score = min(100, base_score)

        # Risk level
        if risk_score >= 80:
            risk_level = 'CRITICAL'
        elif risk_score >= 60:
            risk_level = 'HIGH'
        elif risk_score >= 40:
            risk_level = 'MEDIUM'
        elif risk_score >= 20:
            risk_level = 'LOW'
        else:
            risk_level = 'MINIMAL'

        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'total_findings': total_findings,
            'critical_findings': critical_findings,
            'recommendations': self._generate_card_data_recommendations(scan_results, risk_factors)
        }

    def _generate_card_data_recommendations(self, scan_results: Dict, risk_factors: List[str]) -> List[str]:
        """Generate recommendations based on card data findings."""
        recommendations = []

        if 'CARD_DATA_EXPOSED' in risk_factors:
            recommendations.append('Immediately secure or remove all exposed card data')
            recommendations.append('Implement Microsoft Purview DLP policies for card data')
            recommendations.append('Review access controls for locations containing card data')

        if 'PROHIBITED_DATA_STORED' in risk_factors:
            recommendations.append('URGENT: Remove all track data - storage is prohibited by PCI DSS')
            recommendations.append('Investigate how track data was stored and prevent future occurrences')

        if 'CVV_STORAGE_VIOLATION' in risk_factors:
            recommendations.append('Remove all stored CVV/CVC codes immediately')
            recommendations.append('Update payment processes to prevent CVV storage')

        if 'KUWAIT_REGULATORY_VIOLATION' in risk_factors:
            recommendations.append('Secure Kuwait banking data according to CBK framework')
            recommendations.append('Review data handling procedures for regulatory compliance')

        # General recommendations
        if scan_results['summary']['card_data_found'] > 0:
            recommendations.extend([
                'Implement automated card data discovery and monitoring',
                'Train staff on PCI DSS data handling requirements',
                'Consider data tokenization for legitimate business needs',
                'Schedule regular PCI compliance scans'
            ])

        return recommendations
