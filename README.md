# StripeClient.jl

[![CI](https://github.com/JuliaServices/StripeClient.jl/actions/workflows/ci.yml/badge.svg)](https://github.com/JuliaServices/StripeClient.jl/actions/workflows/ci.yml)

Call Stripe's API from a Julia server: Checkout Sessions and their line items,
refunds, charges and application fees, Connect accounts (onboarding links,
dashboard links, OAuth), Stripe Tax for connected accounts, and webhook signature
checks. Answers parse into typed structs.

It covers the slice of Stripe that a platform taking payments for other
businesses needs, and grows as callers need more.

## Use

Set the secret key for a block of code; every request inside uses it.

```julia
using StripeClient

StripeClient.with_stripe(ENV["STRIPE_SECRET_KEY"]) do
    session = StripeClient.create_checkout_session(Dict{Symbol,Any}(
            :mode => "payment",
            :success_url => "https://example.com/paid",
            :line_items => [Dict{Symbol,Any}(:quantity => 1, :price_data => Dict{Symbol,Any}(
                :currency => "usd", :unit_amount => 2500,
                :product_data => Dict{Symbol,Any}(:name => "Entry fee")))]);
        stripe_account = "acct_123",       # a direct charge on a connected account
        idempotency_key = "order-42")      # safe to send again
    session.url                            # send the payer here
end
```

Parameters are Stripe's own, as a `Dict{Symbol,Any}`; nested dictionaries and
vectors become Stripe's bracket notation (`StripeClient.form_params` shows the
fields a dictionary turns into).

Request functions: `create_checkout_session`, `retrieve_checkout_session`,
`expire_checkout_session`, `list_checkout_session_line_items`, `create_refund`,
`retrieve_refund`, `list_refunds`, `refunded_total`, `retrieve_payment_intent`, `retrieve_charge`,
`retrieve_application_fee`, `create_application_fee_refund`, `create_account`,
`retrieve_account`, `create_account_link`,
`create_login_link`, `oauth_token`, `create_tax_account_session`,
`retrieve_tax_settings`, `list_tax_registrations`, `create_tax_location`,
`create_tax_product`, and the low-level `request(T, method, path; ...)` escape
hatch for endpoints without a dedicated wrapper. Pass an uppercase method and a
relative path such as `"v1/customers"`. The client encodes the individual path
segments. Pass query parameters separately with `query`.

Webhooks:

```julia
event = StripeClient.construct_webhook_event(String(req.body),
    HTTP.header(req, "Stripe-Signature"), ENV["STRIPE_WEBHOOK_SECRET"])
```

## Errors

- `StripeClient.AuthenticationError`: Stripe refused the API key (HTTP 401 or
  403). The server's configuration is wrong; don't pass the 401 on to your own
  client.
- `StripeClient.ConnectionError`: Stripe could not be reached, did not answer
  in time (10 s to connect, 30 s in all; set `timeout` on `with_stripe`), or the
  connection broke before its answer arrived. Retry POSTs with the same
  `idempotency_key`.
- `StripeClient.SignatureVerificationError`: a webhook's signature does not
  match.
- Any other refusal is an `HTTP.StatusError`. `StripeClient.error_message(e)`
  extracts Stripe's `error.message`, and
  `StripeClient.permanent_request_error_message(e)` returns it only when sending
  the request again would fail the same way (HTTP 400, 402, or 404), and
  `nothing` when a retry might work.

## Trimming

The package compiles with `juliac --trim=safe` on Julia 1.14 and later; CI
builds and runs `test/trim/main.jl` to keep it that way. On Julia 1.13 the
verifier rejects Base's ScopedValues update, which `with_stripe` uses.

A keyword argument whose value can be `nothing` at runtime, such as a page loop's
cursor or an optional amount, makes the call fail the verifier. The PaymentIntent,
charge, line item, and application fee calls have a positional form for that:
`retrieve_payment_intent(id, stripe_account)`, `retrieve_charge(id, stripe_account)`,
`list_checkout_session_line_items(id, stripe_account, limit, starting_after)`, and
`create_application_fee_refund(fee_id, amount, idempotency_key, metadata)`.
