"""Design documents: what an application is meant to do, read into rules.

A scan knows what a target *does*: its pages, its parameters, its answers.
It does not know what the target is *meant* to do — that a customer sees
only their own parcels, that the daily report is for the desk, that a
declared value is never below zero. A tester learns that from the design
document (an FSD) and aims at it. This package gives RiftScope the same
reading:

- ``sections``  the document's text, split by its headings. Code, no model.
- ``items``     what a document says, as one of nine kinds of item, each
                with the sentence it came from; the check that the sentence
                is really in the section.
- ``reader``    reads a document section by section: the reading seat's
                model (app/ai/routing.py), or the built-in reader where no
                model may or can.
- ``linking``   joins items to the Function Catalog and to the target's
                accounts. Code, no model.

A design document is the customer's, not RiftScope's: it is **untrusted
data**, fenced in every prompt like a page of the target, and nothing it
says widens a scope, names a host to test or turns a switch. What is read
is a list of items a person reviews; only an approved item steers a scan
(app/design/rules.py), and one a person typed counts the same.
"""
