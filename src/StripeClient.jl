"""
    StripeClient

Calls Stripe's REST API: Checkout Sessions and their line items, refunds, charges
and application fees, Connect accounts with their onboarding, dashboard, and OAuth
links, Stripe Tax for connected accounts, and webhook signature checks. Answers parse into typed structs; fields a struct does
not declare are skipped.

Requests use the client that [`with_stripe`](@ref) sets for a block of code. Pass
`stripe_account` to act on a connected account (Stripe Connect direct charges).

The package compiles with `juliac --trim=safe`.
"""
module StripeClient

using HTTP, JSON, SHA, ScopedValues

"Stripe's API host."
const API_BASE_URL = "https://api.stripe.com"
"Stripe's Connect OAuth host."
const CONNECT_BASE_URL = "https://connect.stripe.com"
"""
The Stripe API version that tax locations and tax products are created with: the
first version that accepts their performance-location fields.
"""
const TAX_API_VERSION = "2025-05-28.basil"
"""
The Stripe API version that PaymentIntents are read with: the first version that
returns `latest_charge`. An account whose default version is older gets its
charges in a list instead.
"""
const PAYMENT_INTENT_API_VERSION = "2022-11-15"

# ══════════════════════════════════════════════════════════════════════════════
# Client
# ══════════════════════════════════════════════════════════════════════════════

# Stripe's own libraries wait 30 s to connect and 80 s for an answer. These calls
# usually run inside someone's web request, so they give up sooner: 10 s to
# connect and 30 s for the whole call. HTTP.jl never resends a request whose
# answer timed out.
const CONNECT_TIMEOUT_SECONDS = 10
const TIMEOUT_SECONDS = 30

struct Client
    api_key::String
    base_url::String
    "Seconds one call may take in all, HTTP.jl's retries included."
    timeout::Int
end

const STRIPE_CLIENT = ScopedValue{Union{Client,Nothing}}(nothing)

"""
    with_stripe(f, api_key; base_url = API_BASE_URL, timeout = 30)

Run `f()` with a client for the secret key `api_key`; every request function
called inside `f` uses it. `timeout` caps the seconds one request may take in
all. With an empty `api_key`, `f` runs with no client, even inside another
`with_stripe`, and any request in it throws.

```julia
StripeClient.with_stripe(ENV["STRIPE_SECRET_KEY"]) do
    StripeClient.retrieve_account("acct_123")
end
```
"""
function with_stripe(f::F, api_key::String; base_url::String = API_BASE_URL,
                     timeout::Int = TIMEOUT_SECONDS) where {F}
    _validate_header("Authorization", api_key)
    client = isempty(api_key) ? nothing : Client(api_key, String(rstrip(base_url, '/')), timeout)
    @with STRIPE_CLIENT => client f()
end

function _get_client()::Client
    client = STRIPE_CLIENT[]
    client === nothing && error("No Stripe client set. Use `with_stripe` to set credentials.")
    return client
end

# ══════════════════════════════════════════════════════════════════════════════
# Errors
# ══════════════════════════════════════════════════════════════════════════════

"""
    AuthenticationError(status, message)

Stripe refused the API key: an HTTP 401 (the key is wrong or revoked) or 403 (the
key may not use this endpoint or connected account). `message` is Stripe's
explanation.

It means the server's configuration is wrong, not that its user did anything
wrong, so a web server should not pass the 401 or 403 on to its own client.
"""
struct AuthenticationError <: Exception
    status::Int
    message::String
end

Base.showerror(io::IO, e::AuthenticationError) =
    print(io, "StripeClient.AuthenticationError (HTTP ", e.status, "): ", e.message)

"""
    ConnectionError(reason)

Stripe could not be reached, did not answer within the client's timeout, or the
connection broke before its answer arrived. Trying again can succeed. A request
that failed this way may still have reached Stripe, so send a retried POST with
the same `idempotency_key`.
"""
struct ConnectionError <: Exception
    reason::String
end

Base.showerror(io::IO, e::ConnectionError) =
    print(io, "StripeClient.ConnectionError: ", e.reason)

"""
    SignatureVerificationError()

A webhook's `Stripe-Signature` header does not match its payload and the
endpoint secret, or its timestamp is outside the allowed age.
"""
struct SignatureVerificationError <: Exception end

Base.showerror(io::IO, ::SignatureVerificationError) = print(io,
    "StripeClient.SignatureVerificationError: the Stripe-Signature header does not ",
    "match the payload, or its timestamp is too old")

@defaults struct _ErrorDetail
    message::Union{String,Nothing} = nothing
end

@defaults struct _ErrorEnvelope
    error::Union{_ErrorDetail,Nothing} = nothing
end

"""
    error_message(e::HTTP.StatusError) -> String

Extract Stripe's `error.message` from a failed API response, or a fallback
message naming the HTTP status when the response body is not Stripe's JSON error
shape.
"""
function error_message(e::HTTP.StatusError)::String
    response = e.response
    raw = if response isa HTTP.Response
        body = response.body
        body isa String ? body :
            body isa Vector{UInt8} ? String(copy(body)) :
            body isa Base.CodeUnits{UInt8,String} ? String(body) :
            body isa HTTP.BytesBody{Vector{UInt8}} ? String(copy(body.data)) :
            body isa HTTP.BytesBody{Base.CodeUnits{UInt8,String}} ? String(body.data) : ""
    else
        ""
    end
    message = try
        parsed = JSON.parse(raw, _ErrorEnvelope)
        parsed.error === nothing ? nothing : parsed.error.message
    catch
        nothing
    end
    message isa String && !isempty(message) && return message
    return "Stripe rejected the request (HTTP $(e.status))"
end

"""
    permanent_request_error_message(e) -> Union{String,Nothing}

Stripe's message when `e` is a request Stripe refused outright: an HTTP 400
(invalid request), 402 (for example a declined card), or 404 (no such object).
Such a request fails the same way every time it is sent. Returns `nothing` for
anything worth retrying: network failures, timeouts, rate limits, and Stripe's
5xx answers.
"""
@noinline function permanent_request_error_message(@nospecialize(e))::Union{String,Nothing}
    e isa HTTP.StatusError || return nothing
    e.status in (400, 402, 404) || return nothing
    return error_message(e)
end

@noinline function _throw_if_unavailable(@nospecialize(e))
    e isa HTTP.TimeoutError &&
        throw(ConnectionError("no answer in time ($(e.operation))"))
    e isa HTTP.ConnectError &&
        throw(ConnectionError("could not connect to $(e.address)"))
    e isa HTTP.DNSError &&
        throw(ConnectionError("could not look up $(e.hostname)"))
    # Any other failure in HTTP.jl's transport means Stripe's answer never arrived:
    # the connection was reset or closed early, the answer was garbled, or a TLS or
    # HTTP/2 stream failed. A StatusError is an answer, so it passes through.
    if (e isa HTTP.HTTPError && !(e isa HTTP.StatusError)) ||
       e isa EOFError || e isa Base.IOError || e isa SystemError
        throw(ConnectionError("the connection failed before Stripe answered"))
    end
    return nothing
end

@noinline function _throw_if_auth_error(@nospecialize(e))
    e isa HTTP.StatusError || return nothing
    e.status == 401 || e.status == 403 || return nothing
    throw(AuthenticationError(Int(e.status), error_message(e)))
end

# ══════════════════════════════════════════════════════════════════════════════
# Requests
# ══════════════════════════════════════════════════════════════════════════════

function _validate_header(name::String, value::String)
    any(b -> b < 0x20 || b == 0x7f, codeunits(value)) &&
        throw(ArgumentError("Stripe header $name contains invalid control characters"))
    return value
end

function _headers(client::Client, idempotency_key::Union{String,Nothing},
                  stripe_account::Union{String,Nothing},
                  stripe_version::Union{String,Nothing})
    h = Dict(
        "Authorization" => "Bearer " * client.api_key,
        "Content-Type" => "application/x-www-form-urlencoded"
    )
    idempotency_key !== nothing && (h["Idempotency-Key"] = _validate_header("Idempotency-Key", idempotency_key))
    stripe_account !== nothing && (h["Stripe-Account"] = _validate_header("Stripe-Account", stripe_account))
    stripe_version !== nothing && (h["Stripe-Version"] = _validate_header("Stripe-Version", stripe_version))
    return h
end

"""
    form_params(params::Dict{Symbol,Any}) -> Vector{Pair{String,String}}

The form fields Stripe reads for `params`, in its bracket notation: a nested
dictionary `Dict(:a => Dict(:b => 1))` becomes `"a[b]" => "1"`, a `Vector{String}`
becomes repeated `"key[]"` fields, and other vectors become indexed `"key[0]"`,
`"key[1]"` fields. `nothing` values are left out.

Values may be `String`, `Symbol`, `Int`, `Bool`, `Float64`, `Dict{Symbol,Any}`,
`Dict{String,String}`, `Dict{Symbol,String}`, `Dict{Symbol,Int}`,
`Vector{String}`, `Vector{Dict{Symbol,Any}}`, or `Vector{Any}`. Any other type
throws an `ArgumentError`.
"""
form_params(params::Dict{Symbol,Any}) = _to_form_params(params, "")

# One method or branch per value type, so `juliac --trim` can check every call.
function _to_form_params(data::Dict{Symbol,Any}, prefix::String)
    params = Pair{String,String}[]
    for (k, v) in data
        key = isempty(prefix) ? string(k) : "$(prefix)[$(k)]"
        _append_form_value!(params, key, v)
    end
    return params
end

function _to_form_params(data::Dict{String,String}, prefix::String)
    params = Pair{String,String}[]
    for (k, v) in data
        key = isempty(prefix) ? k : "$(prefix)[$(k)]"
        push!(params, key => v)
    end
    return params
end

function _append_form_value!(params::Vector{Pair{String,String}}, key::String, @nospecialize(v))
    if v isa Dict{Symbol,Any}
        append!(params, _to_form_params(v, key))
    elseif v isa Dict{String,String}
        append!(params, _to_form_params(v, key))
    elseif v isa Dict{Symbol,String}
        for (k, item) in v
            push!(params, "$(key)[$(k)]" => item)
        end
    elseif v isa Dict{Symbol,Int}
        for (k, item) in v
            push!(params, "$(key)[$(k)]" => string(item))
        end
    elseif v isa Vector{Dict{Symbol,Any}}
        for (i, item) in enumerate(v)
            append!(params, _to_form_params(item, "$(key)[$(i-1)]"))
        end
    elseif v isa Vector{String}
        # Stripe reads `key[]=a&key[]=b` as an array. A bare repeated key reads
        # as a string, which Stripe refuses with "Invalid array" (e.g. `expand`).
        for item in v
            push!(params, "$(key)[]" => item)
        end
    elseif v isa Vector{Any}
        # Every element gets an index: Stripe refuses one key that mixes `key[]`
        # with `key[i][...]`, so a vector of strings and dictionaries needs both
        # kinds indexed.
        for (i, item) in enumerate(v)
            if item isa Dict{Symbol,Any}
                append!(params, _to_form_params(item, "$(key)[$(i-1)]"))
            else
                push!(params, "$(key)[$(i-1)]" => _form_string(item))
            end
        end
    elseif v !== nothing
        push!(params, key => _form_string(v))
    end
    return params
end

@noinline _form_string(@nospecialize(x))::String =
    x isa String ? x :
    x isa Symbol ? String(x) :
    x isa Int ? string(x) :
    x isa Bool ? string(x) :
    x isa Float64 ? string(x) :
    throw(ArgumentError("unsupported form parameter value type: $(typeof(x))"))

_upper_hex_nibble(n::UInt8)::UInt8 = n < 0x0a ? UInt8('0') + n : UInt8('A') + (n - 0x0a)

# Percent-encode every byte outside RFC 3986's unreserved characters.
function _uri_encode(s::String)::String
    io = IOBuffer()
    for b in codeunits(s)
        if (UInt8('A') <= b <= UInt8('Z')) || (UInt8('a') <= b <= UInt8('z')) ||
           (UInt8('0') <= b <= UInt8('9')) ||
           b == UInt8('-') || b == UInt8('.') || b == UInt8('_') || b == UInt8('~')
            write(io, b)
        else
            write(io, UInt8('%'))
            write(io, _upper_hex_nibble(b >> 4))
            write(io, _upper_hex_nibble(b & 0x0f))
        end
    end
    return String(take!(io))
end

_form_encode(pairs::Vector{Pair{String,String}}) =
    join([string(_uri_encode(k), "=", _uri_encode(v)) for (k, v) in pairs], "&")

function _path_segment(id::String)::String
    (isempty(id) || id == "." || id == "..") &&
        throw(ArgumentError("invalid Stripe resource id"))
    for b in codeunits(id)
        if b < 0x20 || b == 0x7f || b == UInt8('/') || b == UInt8('\\') ||
           b == UInt8('?') || b == UInt8('#') || b == UInt8('%')
            throw(ArgumentError("invalid Stripe resource id"))
        end
    end
    return _uri_encode(id)
end

# Public callers supply unescaped path segments. Endpoint wrappers have
# already encoded each resource id before calling _make_request.
function _request_path(path::String)::String
    relative = chopprefix(path, "/")
    return join((_path_segment(String(part)) for part in eachsplit(relative, '/'; keepempty = true)), "/")
end

# Turns the HTTP errors that mean "Stripe refused the key" or "Stripe did not
# answer" into AuthenticationError and ConnectionError; other errors propagate.
# `redirect = false` ensures the API key is never forwarded to a redirect host.
function _send(method::String, url::String, headers, body::Union{String,Nothing}, timeout::Int)
    resp = try
        if body === nothing
            HTTP.request(method, url, headers;
                redirect = false,
                connect_timeout = CONNECT_TIMEOUT_SECONDS, request_timeout = timeout)
        else
            HTTP.request(method, url, headers; body,
                redirect = false,
                connect_timeout = CONNECT_TIMEOUT_SECONDS, request_timeout = timeout)
        end
    catch e
        _throw_if_auth_error(e)
        _throw_if_unavailable(e)
        rethrow()
    end
    200 <= resp.status < 300 || throw(HTTP.StatusError(resp))
    return resp
end

function _make_request(::Type{T}, client::Client, method::String, path::String,
                       body::Union{Dict{Symbol,Any},Nothing} = nothing,
                       query::Union{Dict{Symbol,Any},Nothing} = nothing,
                       idempotency_key::Union{String,Nothing} = nothing,
                       stripe_account::Union{String,Nothing} = nothing,
                       stripe_version::Union{String,Nothing} = nothing) where {T}
    url = string(client.base_url, "/", path)
    headers = _headers(client, idempotency_key, stripe_account, stripe_version)
    if query !== nothing && !isempty(query)
        url = string(url, "?", _form_encode(form_params(query)))
    end
    body_str = body === nothing ? nothing : _form_encode(form_params(body))
    response = _send(method, url, headers, body_str, client.timeout)
    return JSON.parse(String(response.body), T)
end

"""
    request(T, method, path; body = nothing, query = nothing,
            idempotency_key = nothing, stripe_account = nothing,
            stripe_version = nothing) -> T
    request(T, method, path, body, query, idempotency_key, stripe_account, stripe_version) -> T

Send a Stripe REST API request to `path` (such as `"v1/customers"` or
`"v1/payouts"`) using the scoped client from [`with_stripe`](@ref), and parse
the JSON response as `T`. Pass a relative, unescaped path and supply query parameters
separately in `query`. The 8-argument positional form avoids abstract keyword
tuples when optional values are `Union{...,Nothing}` at runtime under
`juliac --trim=safe`.
"""
function request(::Type{T}, method::String, path::String;
                 body::Union{Dict{Symbol,Any},Nothing} = nothing,
                 query::Union{Dict{Symbol,Any},Nothing} = nothing,
                 idempotency_key::Union{String,Nothing} = nothing,
                 stripe_account::Union{String,Nothing} = nothing,
                 stripe_version::Union{String,Nothing} = nothing)::T where {T}
    return request(T, method, path, body, query, idempotency_key, stripe_account, stripe_version)
end

function request(::Type{T}, method::String, path::String,
                 body::Union{Dict{Symbol,Any},Nothing},
                 query::Union{Dict{Symbol,Any},Nothing},
                 idempotency_key::Union{String,Nothing},
                 stripe_account::Union{String,Nothing},
                 stripe_version::Union{String,Nothing})::T where {T}
    !isempty(method) && all(c -> 'A' <= c <= 'Z', method) ||
        throw(ArgumentError("Use an uppercase Stripe request method"))
    return _make_request(T, _get_client(), method, _request_path(path),
        body, query, idempotency_key, stripe_account, stripe_version)
end

# ══════════════════════════════════════════════════════════════════════════════
# Response types
# ══════════════════════════════════════════════════════════════════════════════

"One page of a Stripe list. Pass the last item's `id` as `starting_after` for the next page."
@defaults struct ListResponse{T}
    data::Vector{T}
    object::String = "list"
    has_more::Bool = false
    url::Union{String,Nothing} = nothing
end

"A Stripe Product, as [`create_tax_product`](@ref) returns it."
@defaults struct Product
    id::String
    name::String
    object::String = "product"
    active::Bool = true
    description::Union{String,Nothing} = nothing
    default_price::Union{String,Nothing} = nothing
    images::Union{Vector{String},Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
    type::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    updated::Union{Int,Nothing} = nothing
    livemode::Union{Bool,Nothing} = nothing
    url::Union{String,Nothing} = nothing
    unit_label::Union{String,Nothing} = nothing
    statement_descriptor::Union{String,Nothing} = nothing
    shippable::Union{Bool,Nothing} = nothing
    tax_code::Union{String,Nothing} = nothing
end

@defaults struct CheckoutAutomaticTax
    enabled::Bool = false
    status::Union{String,Nothing} = nothing
    liability::Union{Dict{String,Any},Nothing} = nothing
end

@defaults struct CheckoutTaxRateBreakdown
    display_name::Union{String,Nothing} = nothing
    effective_percentage::Union{Float64,Nothing} = nothing
    percentage::Union{Float64,Nothing} = nothing
    jurisdiction::Union{String,Nothing} = nothing
    jurisdiction_level::Union{String,Nothing} = nothing
    state::Union{String,Nothing} = nothing
    country::Union{String,Nothing} = nothing
    tax_type::Union{String,Nothing} = nothing
end

@defaults struct CheckoutTaxBreakdownItem
    amount::Int = 0
    taxable_amount::Union{Int,Nothing} = nothing
    rate::CheckoutTaxRateBreakdown = CheckoutTaxRateBreakdown()
end

@defaults struct CheckoutTotalBreakdown
    taxes::Vector{CheckoutTaxBreakdownItem} = CheckoutTaxBreakdownItem[]
end

@defaults struct CheckoutTotalDetails
    amount_discount::Int = 0
    amount_shipping::Union{Int,Nothing} = nothing
    amount_tax::Int = 0
    "Present only when the request expands `total_details.breakdown`."
    breakdown::Union{CheckoutTotalBreakdown,Nothing} = nothing
end

"A Checkout Session. Amounts are in the currency's smallest unit, such as cents."
@defaults struct CheckoutSession
    id::String
    mode::String
    object::String = "checkout.session"
    status::Union{String,Nothing} = nothing
    payment_status::Union{String,Nothing} = nothing
    url::Union{String,Nothing} = nothing
    success_url::Union{String,Nothing} = nothing
    cancel_url::Union{String,Nothing} = nothing
    client_reference_id::Union{String,Nothing} = nothing
    customer::Union{String,Nothing} = nothing
    customer_email::Union{String,Nothing} = nothing
    customer_creation::Union{String,Nothing} = nothing
    amount_subtotal::Union{Int,Nothing} = nothing
    amount_total::Union{Int,Nothing} = nothing
    currency::Union{String,Nothing} = nothing
    payment_intent::Union{String,Nothing} = nothing
    subscription::Union{String,Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    expires_at::Union{Int,Nothing} = nothing
    livemode::Union{Bool,Nothing} = nothing
    allow_promotion_codes::Union{Bool,Nothing} = nothing
    automatic_tax::Union{CheckoutAutomaticTax,Nothing} = nothing
    total_details::Union{CheckoutTotalDetails,Nothing} = nothing
end

"A refund. `status` is `pending`, `requires_action`, `succeeded`, `failed`, or `canceled`."
@defaults struct Refund
    id::String
    object::String = "refund"
    amount::Union{Int,Nothing} = nothing
    currency::Union{String,Nothing} = nothing
    payment_intent::Union{String,Nothing} = nothing
    charge::Union{String,Nothing} = nothing
    status::Union{String,Nothing} = nothing
    failure_reason::Union{String,Nothing} = nothing
    reason::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
end

"""
One tax on a [`LineItem`](@ref): the amount Stripe charged at one rate.
`taxability_reason` says why, such as `standard_rated` or `not_collecting`.
"""
@defaults struct LineItemTax
    amount::Int = 0
    taxable_amount::Union{Int,Nothing} = nothing
    taxability_reason::Union{String,Nothing} = nothing
    rate::CheckoutTaxRateBreakdown = CheckoutTaxRateBreakdown()
end

"The price a line item was sold at. `product` is the product's id."
@defaults struct LineItemPrice
    id::Union{String,Nothing} = nothing
    product::Union{String,Nothing} = nothing
    unit_amount::Union{Int,Nothing} = nothing
    currency::Union{String,Nothing} = nothing
end

"""
One line of a Checkout Session. Amounts are in the smallest currency unit, and
`amount_total` is what the line charged, its tax included.
"""
@defaults struct LineItem
    id::String
    object::String = "item"
    amount_subtotal::Int = 0
    amount_discount::Int = 0
    amount_tax::Int = 0
    amount_total::Int = 0
    currency::Union{String,Nothing} = nothing
    description::Union{String,Nothing} = nothing
    quantity::Union{Int,Nothing} = nothing
    price::Union{LineItemPrice,Nothing} = nothing
    taxes::Vector{LineItemTax} = LineItemTax[]
end

"""
A PaymentIntent. Once `status` is `succeeded`, `latest_charge` is the id of the
charge that collected its money ([`retrieve_charge`](@ref)). `payment_method` is the
payment method ID when present.
"""
@defaults struct PaymentIntent
    id::String
    object::String = "payment_intent"
    status::Union{String,Nothing} = nothing
    amount::Union{Int,Nothing} = nothing
    amount_received::Union{Int,Nothing} = nothing
    currency::Union{String,Nothing} = nothing
    latest_charge::Union{String,Nothing} = nothing
    application_fee_amount::Union{Int,Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
    payment_method::Union{String,Nothing} = nothing
end

"""
A charge: one attempt to collect a PaymentIntent's money. On a direct charge it
lives on the connected account, and `application_fee` is the id of the
platform's fee on it ([`retrieve_application_fee`](@ref)). Stripe can create that
fee a moment after the charge succeeds, so `application_fee` can be `nothing`
while `application_fee_amount` is set: fetch the charge again later rather than
taking it to mean there is no fee. `status` is `succeeded`, `pending`, or `failed`.
"""
@defaults struct Charge
    id::String
    object::String = "charge"
    amount::Union{Int,Nothing} = nothing
    amount_refunded::Union{Int,Nothing} = nothing
    currency::Union{String,Nothing} = nothing
    status::Union{String,Nothing} = nothing
    payment_intent::Union{String,Nothing} = nothing
    application_fee::Union{String,Nothing} = nothing
    application_fee_amount::Union{Int,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
end

"""
The platform's fee on a direct charge, as the platform's own account sees it.
`amount_refunded` is how much of `amount` has gone back to the connected account
(`account`) so far.
"""
@defaults struct ApplicationFee
    id::String
    object::String = "application_fee"
    amount::Int = 0
    amount_refunded::Int = 0
    refunded::Bool = false
    currency::Union{String,Nothing} = nothing
    account::Union{String,Nothing} = nothing
    charge::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
end

"Part or all of an application fee, given back to the connected account that paid it."
@defaults struct FeeRefund
    id::String
    object::String = "fee_refund"
    amount::Int = 0
    currency::Union{String,Nothing} = nothing
    fee::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
end

"""
A connected account. Nested objects such as `business_profile` and `settings`
are not kept; each optional nested struct adds code that `juliac --trim` must
check, so add one when a caller needs it.
"""
@defaults struct Account
    id::String
    object::String = "account"
    type::Union{String,Nothing} = nothing
    business_type::Union{String,Nothing} = nothing
    charges_enabled::Union{Bool,Nothing} = nothing
    country::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    default_currency::Union{String,Nothing} = nothing
    details_submitted::Union{Bool,Nothing} = nothing
    email::Union{String,Nothing} = nothing
    metadata::Union{Dict{String,String},Nothing} = nothing
    payouts_enabled::Union{Bool,Nothing} = nothing
    "Values vary in type (lists, numbers, strings, `nothing`); check each one's type before use."
    requirements::Dict{String,Any} = Dict{String,Any}()
end

"A one-time link that sends a connected account's owner through Stripe's onboarding."
@defaults struct AccountLink
    url::String
    object::String = "account_link"
    created::Union{Int,Nothing} = nothing
    expires_at::Union{Int,Nothing} = nothing
end

"A one-time link into an Express or Custom account's Stripe dashboard."
@defaults struct LoginLink
    url::String
    object::String = "login_link"
    created::Union{Int,Nothing} = nothing
end

"The answer to a Connect OAuth code exchange. `stripe_user_id` is the linked account's id."
@defaults struct OAuthTokenResponse
    stripe_user_id::String
    livemode::Union{Bool,Nothing} = nothing
    scope::Union{String,Nothing} = nothing
end

"A short-lived session for Stripe's embedded Connect components. Hand `client_secret` only to the account's owner."
@defaults struct AccountSession
    account::String
    client_secret::String
    expires_at::Int
    object::String = "account_session"
    livemode::Bool = false
end

@defaults struct TaxSettingsPendingDetails
    missing_fields::Union{Vector{String},Nothing} = nothing
end

@defaults struct TaxSettingsStatusDetails
    pending::Union{TaxSettingsPendingDetails,Nothing} = nothing
end

"An account's Stripe Tax settings. `status` is `active` or `pending`."
@defaults struct TaxSettings
    object::String = "tax.settings"
    status::String = "pending"
    status_details::Union{TaxSettingsStatusDetails,Nothing} = nothing
    defaults::Union{Dict{String,Any},Nothing} = nothing
    head_office::Union{Dict{String,Any},Nothing} = nothing
    livemode::Bool = false
end

@defaults struct TaxRegistrationUSOptions
    state::Union{String,Nothing} = nothing
    type::Union{String,Nothing} = nothing
end

@defaults struct TaxRegistrationCountryOptions
    us::Union{TaxRegistrationUSOptions,Nothing} = nothing
end

"Where an account is registered to collect tax."
@defaults struct TaxRegistration
    id::String
    country::String
    status::String
    object::String = "tax.registration"
    country_options::Union{TaxRegistrationCountryOptions,Nothing} = nothing
    active_from::Union{Int,Nothing} = nothing
    expires_at::Union{Int,Nothing} = nothing
    livemode::Bool = false
end

"A place where a taxable service is performed, such as an event venue. `type` is `performance`."
@defaults struct TaxLocation
    id::String
    object::String = "tax.location"
    description::Union{String,Nothing} = nothing
    type::Union{String,Nothing} = nothing
    address::Union{Dict{String,Any},Nothing} = nothing
end

"""
A webhook event. `data["object"]` holds the object the event is about, as parsed
JSON. `account` is set for events from connected accounts.
"""
@defaults struct WebhookEvent
    id::String
    type::String
    object::String = "event"
    api_version::Union{String,Nothing} = nothing
    created::Union{Int,Nothing} = nothing
    data::Union{Dict{String,Any},Nothing} = nothing
    livemode::Union{Bool,Nothing} = nothing
    pending_webhooks::Union{Int,Nothing} = nothing
    request::Union{Dict{String,Any},Nothing} = nothing
    account::Union{String,Nothing} = nothing
end

# ══════════════════════════════════════════════════════════════════════════════
# Checkout Sessions
# ══════════════════════════════════════════════════════════════════════════════

"""
    create_checkout_session(params; stripe_account = nothing, idempotency_key = nothing) -> CheckoutSession
    create_checkout_session(params, stripe_account, idempotency_key) -> CheckoutSession

Create a Checkout Session from `params`, Stripe's create parameters as a
`Dict{Symbol,Any}` (see [`form_params`](@ref) for the value types it takes).
`params` needs `:mode` and `:success_url`.

```julia
StripeClient.create_checkout_session(Dict{Symbol,Any}(
    :mode => "payment",
    :success_url => "https://example.com/paid",
    :line_items => [Dict{Symbol,Any}(:quantity => 1, :price_data => Dict{Symbol,Any}(
        :currency => "usd", :unit_amount => 2500,
        :product_data => Dict{Symbol,Any}(:name => "Entry fee")))],
); idempotency_key = "order-42")
```
"""
function create_checkout_session(params::Dict{Symbol,Any};
                                 stripe_account::Union{String,Nothing} = nothing,
                                 idempotency_key::Union{String,Nothing} = nothing)::CheckoutSession
    return create_checkout_session(params, stripe_account, idempotency_key)
end

function create_checkout_session(params::Dict{Symbol,Any},
                                 stripe_account::Union{String,Nothing},
                                 idempotency_key::Union{String,Nothing})::CheckoutSession
    return _make_request(CheckoutSession, _get_client(), "POST", "v1/checkout/sessions",
                         params, nothing, idempotency_key, stripe_account, nothing)
end

"""
    retrieve_checkout_session(id; expand = String[], stripe_account = nothing) -> CheckoutSession
    retrieve_checkout_session(id, expand, stripe_account) -> CheckoutSession

Fetch a Checkout Session. `expand` names fields to include in full, such as
`"total_details.breakdown"`. Fields this struct keeps as ids (`payment_intent`,
`customer`, `subscription`) cannot be expanded.
"""
function retrieve_checkout_session(id::String; expand::Vector{String} = String[],
                                   stripe_account::Union{String,Nothing} = nothing)::CheckoutSession
    return retrieve_checkout_session(id, expand, stripe_account)
end

function retrieve_checkout_session(id::String, expand::Vector{String},
                                   stripe_account::Union{String,Nothing})::CheckoutSession
    query = isempty(expand) ? nothing : Dict{Symbol,Any}(:expand => expand)
    return _make_request(CheckoutSession, _get_client(), "GET",
                         "v1/checkout/sessions/" * _path_segment(id),
                         nothing, query, nothing, stripe_account, nothing)
end

"""
    expire_checkout_session(id; stripe_account = nothing) -> CheckoutSession
    expire_checkout_session(id, stripe_account) -> CheckoutSession

Close an `open` Checkout Session so it can no longer be paid.
"""
function expire_checkout_session(id::String;
                                 stripe_account::Union{String,Nothing} = nothing)::CheckoutSession
    return expire_checkout_session(id, stripe_account)
end

function expire_checkout_session(id::String,
                                 stripe_account::Union{String,Nothing})::CheckoutSession
    return _make_request(CheckoutSession, _get_client(), "POST",
                         ("v1/checkout/sessions/" * _path_segment(id)) * "/expire",
                         nothing, nothing, nothing, stripe_account, nothing)
end

"""
    list_checkout_session_line_items(id; stripe_account = nothing, limit = 100,
                                     starting_after = nothing) -> ListResponse{LineItem}
    list_checkout_session_line_items(id, stripe_account, limit, starting_after) -> ListResponse{LineItem}

One page of a Checkout Session's line items, each with its own `taxes`. A session
in `payment` mode has at most 100 lines, so the default `limit` returns them all.
"""
function list_checkout_session_line_items(id::String;
                                          stripe_account::Union{String,Nothing} = nothing,
                                          limit::Int = 100,
                                          starting_after::Union{String,Nothing} = nothing)::ListResponse{LineItem}
    return list_checkout_session_line_items(id, stripe_account, limit, starting_after)
end

function list_checkout_session_line_items(id::String, stripe_account::Union{String,Nothing},
                                          limit::Int, starting_after::Union{String,Nothing})::ListResponse{LineItem}
    query = Dict{Symbol,Any}(:limit => limit, :expand => ["data.taxes"])
    starting_after !== nothing && (query[:starting_after] = starting_after)
    return _make_request(ListResponse{LineItem}, _get_client(), "GET",
                         ("v1/checkout/sessions/" * _path_segment(id)) * "/line_items",
                         nothing, query, nothing, stripe_account, nothing)
end

# ══════════════════════════════════════════════════════════════════════════════
# Refunds
# ══════════════════════════════════════════════════════════════════════════════

"""
    create_refund(; payment_intent, amount = nothing, stripe_account = nothing,
                  idempotency_key = nothing, refund_application_fee = false,
                  metadata = Dict{String,String}()) -> Refund
    create_refund(payment_intent, amount, stripe_account, idempotency_key,
                  refund_application_fee, metadata) -> Refund

Refund a PaymentIntent in full (`amount = nothing`) or in part (`amount` in the
smallest currency unit). For a direct charge, pass the connected account as
`stripe_account`. `refund_application_fee = true` also returns the platform's
application fee to the connected account, in proportion for a partial refund.

`metadata` stays on the refund, so a caller can find its own refund again in
[`list_refunds`](@ref), for example the caller's id for the refund. That works
even after Stripe has forgotten the request's idempotency key (24 hours), when a
lost response would otherwise leave the caller unable to tell its refund from
one made in the Dashboard.
"""
function create_refund(; payment_intent::String, amount::Union{Int,Nothing} = nothing,
                       stripe_account::Union{String,Nothing} = nothing,
                       idempotency_key::Union{String,Nothing} = nothing,
                       refund_application_fee::Bool = false,
                       metadata::Dict{String,String} = Dict{String,String}())::Refund
    return create_refund(payment_intent, amount, stripe_account, idempotency_key,
                         refund_application_fee, metadata)
end

function create_refund(payment_intent::String, amount::Union{Int,Nothing},
                       stripe_account::Union{String,Nothing},
                       idempotency_key::Union{String,Nothing},
                       refund_application_fee::Bool,
                       metadata::Dict{String,String})::Refund
    body = Dict{Symbol,Any}(:payment_intent => payment_intent)
    amount !== nothing && (body[:amount] = amount)
    refund_application_fee && (body[:refund_application_fee] = true)
    isempty(metadata) || (body[:metadata] = metadata)
    return _make_request(Refund, _get_client(), "POST", "v1/refunds",
                         body, nothing, idempotency_key, stripe_account, nothing)
end

"""
    retrieve_refund(id; stripe_account = nothing) -> Refund
    retrieve_refund(id, stripe_account) -> Refund

Fetch a refund, for example to learn how a `pending` one ended when its webhook
never arrived.
"""
function retrieve_refund(id::String; stripe_account::Union{String,Nothing} = nothing)::Refund
    return retrieve_refund(id, stripe_account)
end

function retrieve_refund(id::String, stripe_account::Union{String,Nothing})::Refund
    return _make_request(Refund, _get_client(), "GET", "v1/refunds/" * _path_segment(id),
                         nothing, nothing, nothing, stripe_account, nothing)
end

"""
    list_refunds(; payment_intent, stripe_account = nothing, limit = 100,
                 starting_after = nothing) -> ListResponse{Refund}
    list_refunds(payment_intent, stripe_account, limit, starting_after) -> ListResponse{Refund}

One page of a PaymentIntent's refunds, newest first, on the account that owns
the charge.
"""
function list_refunds(; payment_intent::String,
                      stripe_account::Union{String,Nothing} = nothing,
                      limit::Int = 100,
                      starting_after::Union{String,Nothing} = nothing)::ListResponse{Refund}
    return list_refunds(payment_intent, stripe_account, limit, starting_after)
end

function list_refunds(payment_intent::String, stripe_account::Union{String,Nothing},
                      limit::Int, starting_after::Union{String,Nothing})::ListResponse{Refund}
    query = Dict{Symbol,Any}(:payment_intent => payment_intent, :limit => limit)
    starting_after !== nothing && (query[:starting_after] = starting_after)
    return _make_request(ListResponse{Refund}, _get_client(), "GET", "v1/refunds",
                         nothing, query, nothing, stripe_account, nothing)
end

"""
    refunded_total(payment_intent; stripe_account = nothing) -> Int
    refunded_total(payment_intent, stripe_account) -> Int

The sum of a PaymentIntent's `succeeded` refunds, across every page.
"""
function refunded_total(payment_intent::String;
                        stripe_account::Union{String,Nothing} = nothing)::Int
    return refunded_total(payment_intent, stripe_account)
end

function refunded_total(payment_intent::String,
                        stripe_account::Union{String,Nothing})::Int
    total = 0
    cursor = nothing
    while true
        page = list_refunds(payment_intent, stripe_account, 100, cursor)
        for refund in page.data
            lowercase(something(refund.status, "")) == "succeeded" || continue
            total += something(refund.amount, 0)
        end
        page.has_more || return total
        isempty(page.data) && error("Stripe refund pagination returned has_more without data")
        cursor = last(page.data).id
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# Charges and application fees
# ══════════════════════════════════════════════════════════════════════════════

"""
    retrieve_payment_intent(id; stripe_account = nothing) -> PaymentIntent
    retrieve_payment_intent(id, stripe_account) -> PaymentIntent

Fetch a PaymentIntent, on the connected account for a direct charge.
"""
retrieve_payment_intent(id::String; stripe_account::Union{String,Nothing} = nothing) =
    retrieve_payment_intent(id, stripe_account)

function retrieve_payment_intent(id::String, stripe_account::Union{String,Nothing})::PaymentIntent
    return _make_request(PaymentIntent, _get_client(), "GET", "v1/payment_intents/" * _path_segment(id),
                         nothing, nothing, nothing, stripe_account, PAYMENT_INTENT_API_VERSION)
end

"""
    retrieve_charge(id; stripe_account = nothing) -> Charge
    retrieve_charge(id, stripe_account) -> Charge

Fetch a charge, on the connected account for a direct charge.
"""
retrieve_charge(id::String; stripe_account::Union{String,Nothing} = nothing) =
    retrieve_charge(id, stripe_account)

function retrieve_charge(id::String, stripe_account::Union{String,Nothing})::Charge
    return _make_request(Charge, _get_client(), "GET", "v1/charges/" * _path_segment(id),
                         nothing, nothing, nothing, stripe_account, nothing)
end

"""
    retrieve_application_fee(id) -> ApplicationFee

Fetch the platform's fee on a direct charge, for example to see how much of it
has been refunded. The platform's own account makes this call, so it takes no
`stripe_account`.
"""
function retrieve_application_fee(id::String)::ApplicationFee
    return _make_request(ApplicationFee, _get_client(), "GET", "v1/application_fees/" * _path_segment(id))
end

"""
    create_application_fee_refund(fee_id; amount = nothing, idempotency_key = nothing,
                                  metadata = Dict{String,String}()) -> FeeRefund
    create_application_fee_refund(fee_id, amount, idempotency_key, metadata) -> FeeRefund

Give `amount` of the platform's application fee `fee_id` back to the connected
account that paid it, or all that is left with `amount = nothing`. The platform's
own account makes this call, so it takes no `stripe_account`.

[`create_refund`](@ref) with `refund_application_fee = true` gives the fee back
in proportion to the refund. This gives back an exact amount, as when one charge
paid for several things and only one of them is refunded.

Keep the customer's refunds and the fee's refunds separate for a payment that
uses multicapture: Stripe refuses a partial refund there with
`refund_application_fee = true`, and once this call has refunded part of its fee,
any later refund with that flag.
"""
create_application_fee_refund(fee_id::String; amount::Union{Int,Nothing} = nothing,
                              idempotency_key::Union{String,Nothing} = nothing,
                              metadata::Dict{String,String} = Dict{String,String}()) =
    create_application_fee_refund(fee_id, amount, idempotency_key, metadata)

function create_application_fee_refund(fee_id::String, amount::Union{Int,Nothing},
                                       idempotency_key::Union{String,Nothing},
                                       metadata::Dict{String,String})::FeeRefund
    body = Dict{Symbol,Any}()
    amount !== nothing && (body[:amount] = amount)
    isempty(metadata) || (body[:metadata] = metadata)
    return _make_request(FeeRefund, _get_client(), "POST",
                         ("v1/application_fees/" * _path_segment(fee_id)) * "/refunds",
                         body, nothing, idempotency_key, nothing, nothing)
end

# ══════════════════════════════════════════════════════════════════════════════
# Connect accounts
# ══════════════════════════════════════════════════════════════════════════════

"""
    create_account(params) -> Account

Create a connected account from Stripe's create parameters as a
`Dict{Symbol,Any}`. Send its owner through onboarding with
[`create_account_link`](@ref).

```julia
StripeClient.create_account(Dict{Symbol,Any}(
    :type => "express",
    :capabilities => Dict{Symbol,Any}(
        :card_payments => Dict{Symbol,Any}(:requested => true),
        :transfers => Dict{Symbol,Any}(:requested => true))))
```
"""
function create_account(params::Dict{Symbol,Any})::Account
    return _make_request(Account, _get_client(), "POST", "v1/accounts", params)
end

"""
    retrieve_account(id) -> Account

Fetch a connected account. After onboarding, check `details_submitted` and
`charges_enabled`.
"""
function retrieve_account(id::String)::Account
    return _make_request(Account, _get_client(), "GET", "v1/accounts/" * _path_segment(id))
end

"""
    create_account_link(; account, refresh_url, return_url, type) -> AccountLink

A one-time link that sends `account`'s owner through Stripe's onboarding (`type =
"account_onboarding"`) or details update (`"account_update"`). Stripe sends them
to `return_url` when they finish, and to `refresh_url` when the link has expired
or was already used, where the app should make a new link.
"""
function create_account_link(; account::String, refresh_url::String, return_url::String,
                             type::String)::AccountLink
    body = Dict{Symbol,Any}(
        :account => account,
        :refresh_url => refresh_url,
        :return_url => return_url,
        :type => type
    )
    return _make_request(AccountLink, _get_client(), "POST", "v1/account_links", body)
end

"""
    create_login_link(account_id) -> LoginLink

A one-time link into an Express or Custom account's Stripe dashboard.
"""
function create_login_link(account_id::String)::LoginLink
    return _make_request(LoginLink, _get_client(), "POST",
                         ("v1/accounts/" * _path_segment(account_id)) * "/login_links")
end

"""
    oauth_token(code) -> OAuthTokenResponse

Exchange the Connect OAuth `code` that Stripe adds to the redirect after an
account's owner approves the platform for the id of their existing account. The
request goes to [`CONNECT_BASE_URL`](@ref). An invalid or used `code` throws
`HTTP.StatusError` 400.
"""
function oauth_token(code::String)::OAuthTokenResponse
    client = _get_client()
    headers = ["Authorization" => "Bearer $(client.api_key)",
               "Content-Type" => "application/x-www-form-urlencoded"]
    body = "grant_type=authorization_code&code=" * _uri_encode(code)
    response = _send("POST", CONNECT_BASE_URL * "/oauth/token", headers, body, client.timeout)
    return JSON.parse(String(response.body), OAuthTokenResponse)
end

# ══════════════════════════════════════════════════════════════════════════════
# Stripe Tax for connected accounts
# ══════════════════════════════════════════════════════════════════════════════

"""
    create_tax_account_session(account_id) -> AccountSession

A short-lived session for Stripe's embedded tax settings and tax registrations
components, for one connected account.
"""
function create_tax_account_session(account_id::String)::AccountSession
    body = Dict{Symbol,Any}(
        :account => account_id,
        :components => Dict{Symbol,Any}(
            :tax_settings => Dict{Symbol,Any}(:enabled => true),
            :tax_registrations => Dict{Symbol,Any}(:enabled => true),
        ),
    )
    return _make_request(AccountSession, _get_client(), "POST", "v1/account_sessions", body)
end

"""
    retrieve_tax_settings(stripe_account) -> TaxSettings

A connected account's Stripe Tax settings.
"""
function retrieve_tax_settings(stripe_account::String)::TaxSettings
    return _make_request(TaxSettings, _get_client(), "GET", "v1/tax/settings",
                         nothing, nothing, nothing, stripe_account, nothing)
end

"""
    list_tax_registrations(stripe_account) -> ListResponse{TaxRegistration}

The first page of a connected account's tax registrations.
"""
function list_tax_registrations(stripe_account::String)::ListResponse{TaxRegistration}
    return _make_request(ListResponse{TaxRegistration}, _get_client(), "GET",
                         "v1/tax/registrations",
                         nothing, nothing, nothing, stripe_account, nothing)
end

"""
    create_tax_location(stripe_account, description, address; idempotency_key = nothing) -> TaxLocation
    create_tax_location(stripe_account, description, address, idempotency_key) -> TaxLocation

Create a performance location (where a taxable service such as an event takes
place) on a connected account. `address` holds Stripe's address fields, such as
`:line1`, `:city`, `:state`, `:postal_code`, and `:country`.
"""
function create_tax_location(stripe_account::String, description::String,
                             address::Dict{Symbol,Any};
                             idempotency_key::Union{String,Nothing} = nothing)::TaxLocation
    return create_tax_location(stripe_account, description, address, idempotency_key)
end

function create_tax_location(stripe_account::String, description::String,
                             address::Dict{Symbol,Any},
                             idempotency_key::Union{String,Nothing})::TaxLocation
    return _make_request(TaxLocation, _get_client(), "POST", "v1/tax/locations",
        Dict{Symbol,Any}(:type => "performance", :description => description,
                         :address => address),
        nothing, idempotency_key, stripe_account, TAX_API_VERSION)
end

"""
    create_tax_product(stripe_account, name, tax_code, tax_location_id;
                       metadata = Dict{String,String}(), idempotency_key = nothing) -> Product
    create_tax_product(stripe_account, name, tax_code, tax_location_id,
                       metadata, idempotency_key) -> Product

Create a Product on a connected account whose tax is figured from `tax_code` at
the performance location `tax_location_id`. Use it in a direct charge on the same
account.
"""
function create_tax_product(stripe_account::String, name::String, tax_code::String,
                            tax_location_id::String;
                            metadata::Dict{String,String} = Dict{String,String}(),
                            idempotency_key::Union{String,Nothing} = nothing)::Product
    return create_tax_product(stripe_account, name, tax_code, tax_location_id,
                              metadata, idempotency_key)
end

function create_tax_product(stripe_account::String, name::String, tax_code::String,
                            tax_location_id::String,
                            metadata::Dict{String,String},
                            idempotency_key::Union{String,Nothing})::Product
    return _make_request(Product, _get_client(), "POST", "v1/products",
        Dict{Symbol,Any}(
            :name => name,
            :metadata => metadata,
            :tax_details => Dict{Symbol,Any}(
                :tax_code => tax_code,
                :performance_location => tax_location_id,
            ),
        ),
        nothing, idempotency_key, stripe_account, TAX_API_VERSION)
end

# ══════════════════════════════════════════════════════════════════════════════
# Webhooks
# ══════════════════════════════════════════════════════════════════════════════

function _is_ascii_digits(value::AbstractString)::Bool
    n = ncodeunits(value)
    n > 0 || return false
    for i in 1:n
        b = codeunit(value, i)
        (UInt8('0') <= b <= UInt8('9')) || return false
    end
    return true
end

function _is_hex_sha256(value::AbstractString)::Bool
    ncodeunits(value) == 64 || return false
    for i in 1:64
        b = codeunit(value, i)
        ok = (UInt8('0') <= b <= UInt8('9')) || (UInt8('a') <= b <= UInt8('f'))
        ok || return false
    end
    return true
end

"""
    verify_webhook_signature(payload, signature, secret; tolerance = 300, now_unix = round(Int64, time())) -> Bool

Whether `signature`, the request's `Stripe-Signature` header, signs the raw
request body `payload` with the non-empty endpoint secret `secret` (`whsec_...`),
with a timestamp at most `tolerance` seconds from `now_unix`. While a secret is
being rolled, Stripe sends one `v1` signature per secret; any one of them may
match. Duplicate or non-digit `t=` timestamps, blank secrets, negative
tolerances, and headers with no 64-character lowercase hex `v1=` digest are
rejected.
"""
function verify_webhook_signature(payload::String, signature::String, secret::String;
                                  tolerance::Int = 300,
                                  now_unix::Integer = round(Int64, time()))::Bool
    (isempty(strip(secret)) || tolerance < 0) && return false
    typemin(Int64) <= now_unix <= typemax(Int64) || return false
    timestamp = nothing
    signatures = String[]
    for part in split(signature, ',')
        kv = split(strip(part), '=', limit = 2)
        length(kv) == 2 || continue
        key = strip(kv[1])
        val = String(strip(kv[2]))
        if key == "t"
            (timestamp === nothing && _is_ascii_digits(val)) || return false
            timestamp = val
        elseif key == "v1"
            _is_hex_sha256(val) && push!(signatures, val)
        end
    end
    timestamp === nothing && return false
    isempty(signatures) && return false
    seconds = tryparse(Int64, timestamp)
    seconds === nothing && return false
    abs(Int128(now_unix) - Int128(seconds)) <= Int128(tolerance) || return false
    expected = bytes2hex(hmac_sha256(Vector{UInt8}(secret), string(timestamp, ".", payload)))
    matched = false
    for s in signatures
        matched |= _secure_compare(expected, s)
    end
    return matched
end

"""
    construct_webhook_event(payload, signature, secret; tolerance = 300, now_unix = round(Int64, time())) -> WebhookEvent

Check the signature as [`verify_webhook_signature`](@ref) does, then parse
`payload`. Throws [`SignatureVerificationError`](@ref) when the check fails.

```julia
event = StripeClient.construct_webhook_event(String(req.body),
    HTTP.header(req, "Stripe-Signature"), ENV["STRIPE_WEBHOOK_SECRET"])
event.type == "account.updated" && handle(event.data["object"])
```
"""
function construct_webhook_event(payload::String, signature::String, secret::String;
                                 tolerance::Int = 300,
                                 now_unix::Integer = round(Int64, time()))::WebhookEvent
    verify_webhook_signature(payload, signature, secret; tolerance, now_unix) ||
        throw(SignatureVerificationError())
    return JSON.parse(payload, WebhookEvent)
end

# Compares in time that does not depend on where the strings differ.
function _secure_compare(a::String, b::String)::Bool
    ncodeunits(a) == ncodeunits(b) || return false
    ac = codeunits(a)
    bc = codeunits(b)
    result = 0x00
    for i in eachindex(ac, bc)
        result |= ac[i] ⊻ bc[i]
    end
    return result == 0x00
end

end # module StripeClient
