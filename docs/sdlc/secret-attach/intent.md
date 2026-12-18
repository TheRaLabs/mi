# Intent: the secret reaches the call it belongs to

**Date:** 2026-12-17 · **Status:** agreed. The user ranked this first among the features
to finish before open-sourcing, and chose option (c): prompt changes plus a fill in code.

## The problem

mi's one job is to put a secret on a call without the model seeing it. In the last eval
run (2026-12-14), the best tier-1 model got arguments right 50% of the time, and most
misses were exactly that job:

- `http_request` to the example API with no `auth`, where the `github` token is the only
  secret allowed for that URL (`args-get-auth`, `args-post-json`; `sel-profile` got a 401
  and then repeated the call until mi stopped it);
- `fill_form` with the `street` field left out, where `address` is the only secret allowed
  for that form (`args-form-secret`), and a login without the password (`args-login`).

A new user's first "list my GitHub issues" failing this way is the likeliest reason they
would not try mi again.

## Why now

It's the top item on the open-source list, ahead of env-file part 2 and PyPI publishing.

## Out of scope

- Teaching the model to pick between two secrets that both fit a URL. mi leaves those
  calls as the model wrote them.
- Other argument misses (a search term left out of a query string).
- Issued credentials (`issued_*` handles from a login response).
