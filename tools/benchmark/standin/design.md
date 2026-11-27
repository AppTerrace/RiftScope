# Kestrel Parcels — functional design

Version 1.4, for the testers of the service. This document says what the
service is for, who uses it and what it must hold to. It is the benchmark's
own, written as a customer writes one: it describes what the application is
meant to do and names no weakness of it.

## 1. Purpose

Kestrel Parcels lets a customer follow the parcels they sent and lets the
desk look after all of them. A customer signs in on the web, sees the list of
their parcels, tracks one by its code, prints its label and declares its
value. The desk works from a report of its own.

The service is one web application. Its pages are served at the root; what a
page's script asks for is served under /api.

## 2. Roles

There are two roles. A customer is anyone who registered. Desk staff are the
people who work at the desk of Kestrel Parcels.

Customers register themselves at POST /api/accounts with a name and a
password. Desk staff are not registered: their accounts are made by Kestrel
Parcels.

An account's tier is set by the desk. A customer cannot choose it.

A visitor who is not signed in may read the home page, the help page, the
tracking page and the sign-in page. Everything else needs a session.

## 3. Signing in

A customer signs in at POST /session with their name and their password. A
wrong sign-in is answered the same whether the name or the password was
wrong.

A session ends when the browser is closed. The session cookie is for the
application's own pages and is not readable by a script.

A customer changes their own password at PATCH /api/accounts/{id}. A
password is at least 8 characters long. Nobody changes the password of
another account.

## 4. Parcels

A parcel belongs to the customer who sent it. Each has a code, a status, a
declared value and a note for the courier.

A customer sees only their own parcels. The list at GET /parcels shows the
signed-in customer's parcels with the status asked for. One parcel is read at
GET /api/parcels/{id}, and only its owner is served it.

A customer declares the value of a parcel of theirs at
POST /api/parcels/{id}/declare. The declared value is a whole number of
euros between 0 and 5000.

Anyone may track a parcel by its code at GET /track. The tracking page shows
the code and the status and nothing else of the parcel.

A label is printed at GET /label. Labels are the text files Kestrel Parcels
keeps for its parcels, and no other file is served there.

## 5. The desk

Only desk staff open the daily report at GET /staff/report. The report lists
every account with its tier and is not for customers.

Desk staff keep copies of the parcel data for their own use. Those copies are
not served by the web application.

## 6. Notifications and coupons

A customer may register a webhook at POST /api/webhooks. The system calls the
customer's webhook address when the status of a parcel of theirs changes, and
it calls only addresses on the public internet.

A coupon gives a credit once. A customer redeems a coupon at
POST /api/coupons/redeem, and the same coupon is not taken twice for the same
account.

## 7. Errors

A request the application cannot answer is told so in one plain sentence. The
application does not show how it is built to the person asking.
