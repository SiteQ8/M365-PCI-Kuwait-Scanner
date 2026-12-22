"""python -m unittest

Every number here is published for testing or made up. None of them belongs to anybody.
"""
import asyncio
import unittest

from card_data_detector import CardDataDetector

PLACE = {'type': 'sharepoint_site', 'path': 'Demo'}


def scan(text):
    return asyncio.run(CardDataDetector({})._scan_file_content(text, {'name': 'demo.txt'}, PLACE))


def kinds(text):
    return [f['type'] for f in scan(text)]


class Cards(unittest.TestCase):
    def test_every_brand(self):
        for brand, number in {
            'visa': '4242424242424242', 'mastercard': '5200828282828210', 'amex': '378734493671000',
            'discover': '6011000990139424', 'diners': '36227206271667', 'jcb': '3566002020360505',
        }.items():
            self.assertEqual([f['card_type'] for f in scan(f'card {number} end')], [brand], brand)

    def test_mastercard_that_begins_with_2(self):
        self.assertEqual(scan('card 2223003122003222 end')[0]['card_type'], 'mastercard')

    def test_the_ends_of_a_range(self):
        for number, found in {
            '6440000000000005': ['discover'], '6499999999999996': ['discover'], '6430000000000007': [],
            '3528000000000007': ['jcb'], '3589999999999994': ['jcb'], '3590000000000000': [],
        }.items():
            self.assertEqual([f['card_type'] for f in scan(f'card {number} end')], found, number)

    def test_groups(self):
        for text in ('4242 4242 4242 4242', '4242-4242-4242-4242', '3787 344936 71000'):
            self.assertEqual(kinds(text), ['credit_card_number'], text)

    def test_wrong_check_digit(self):
        self.assertEqual(scan('card 4242424242424241 end'), [])

    def test_longer_number(self):
        self.assertEqual(scan('order 994242424242424242 end'), [])

    def test_published_test_numbers_are_passed_over(self):
        self.assertEqual(scan('4111111111111111, 5555 5555 5555 4444'), [])

    def test_no_digit_of_the_card_leaves(self):
        finding = scan('card 4242 4242 4242 4242, next 5200 8282 8282 8210')[0]
        self.assertEqual(finding['masked_number'], '4242********4242')
        self.assertFalse(any(c.isdigit() for c in finding['context']))


class Beside(unittest.TestCase):
    def test_cvv_is_reported_once(self):
        self.assertEqual(kinds('card 4242 4242 4242 4242 code 123').count('cvv_near_card'), 1)

    def test_cvv_needs_a_card(self):
        self.assertEqual(scan('room 123'), [])

    def test_the_groups_of_an_iban_are_no_code(self):
        self.assertEqual(kinds('card 4242 4242 4242 4242 or KW00 DEMO 0000 0000 0000 0000 0000 00'), ['credit_card_number', 'kuwait_banking_data'])

    def test_an_amount_is_no_code(self):
        for text in ('Return 18.500 KD to card 4242 4242 4242 4242', 'card 4242424242424242, 1,250.000 KD'):
            self.assertEqual(kinds(text), ['credit_card_number'], text)
        self.assertIn('cvv_near_card', kinds('18.500 KD, card 4242 4242 4242 4242, code 123.'))

    def test_track_data(self):
        self.assertIn('track_data', kinds('%B4242424242424242^DEMO/CARDHOLDER^99121010000000000000?'))
        self.assertIn('track_data', kinds(';4242424242424242=99121010000000000000?'))

    def test_iban(self):
        for text in ('KW00DEMO0000000000000000000000', 'KW00 DEMO 0000 0000 0000 0000 0000 00'):
            self.assertEqual(kinds(text), ['kuwait_banking_data'], text)

    def test_name(self):
        self.assertEqual(kinds('Name on card: DEMO CARDHOLDER'), ['cardholder_data'])


class Whole(unittest.TestCase):
    def test_a_log_is_opened(self):
        for name, opened in {'terminal.log': True, 'orders.tsv': True, 'photo.png': False, 'README': False}.items():
            self.assertEqual(CardDataDetector({})._should_scan_file({'name': name}), opened, name)

    def test_scan(self):
        class Connector:
            async def get_sharepoint_files(self, path):
                return [{'name': 'a.txt'}, {'name': 'b.exe'}, {'name': 'c.txt', 'size': 200 * 1024 * 1024}]

            async def get_file_content(self, file):
                return 'card 4242424242424242'

        result = asyncio.run(CardDataDetector({}).scan_all_locations(Connector(), [PLACE]))
        self.assertEqual(result['summary']['files_scanned'], 1)
        self.assertEqual(result['patterns_detected'], {'credit_card_number': 1})
        self.assertEqual(result['summary']['high_risk_locations'], ['Demo'])
        self.assertEqual(result['risk_assessment']['risk_score'], 25)


if __name__ == '__main__':
    unittest.main()
