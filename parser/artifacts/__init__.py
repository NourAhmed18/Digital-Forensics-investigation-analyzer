"""Parsers for historical artifacts (event logs, Linux logs, browser databases, CSV).

Each parser only READS evidence and returns plain dictionaries; database inserts
live in parser/importer.py.
"""
