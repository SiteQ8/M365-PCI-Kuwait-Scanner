# Contributing

Open an issue first when you want to add a kind of data, and say how it is told apart from other numbers.

For a change to the detector:

- Add a test to `test_card_data_detector.py` for a text that should be found and one that should not.
- Use only numbers that a card brand publishes for testing, or invented ones such as `KW00DEMO`. Never a real card, account or name.
- Nothing in a result may show a digit of the number, except the first four and the last four.
- `python -m unittest` passes.

A false alarm is worth reporting too. Send the shape of the text, not the text.
