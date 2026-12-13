"""Scenario script: HTTP methods a read-only endpoint does not accept.

Run by the Scenario Engine as a separate process:

    python http_method_abuse.py <base_url> '<json parameters>'

It reads the public product list, then sends `attempts` requests to the same
endpoint with PUT, PATCH and DELETE in turn, waiting `interval_seconds` between
them, and reads the list again. No request has a body, a login or a token. Every
one must be refused with 405, and the products must be the same as before. It
prints one JSON summary line on stdout. Standard library only.

The endpoint and the methods are fixed here, not parameters: ShopCloud has no
handler that changes or deletes a product.

Exit code:
    0  every request was refused with 405 and the products did not change
    1  the product list could not be read first, so nothing else was sent
    2  a request was not refused with 405, or the products changed. If a request
       was accepted (2xx) or the products changed, the summary says
       "method_control_failed": true. The script stops at the first accepted one.
"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the 3xx comes back as an HTTPError with its own
    status, so no request can leave the target the platform passed in."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)

ENDPOINT = "/api/products"
METHODS = ("PUT", "PATCH", "DELETE")


def send(base_url, method):
    """One request without a body. Returns (status, response body); status is None on a transport error."""
    request = urllib.request.Request(base_url + ENDPOINT, method=method)
    try:
        with OPENER.open(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, b""
    except (urllib.error.URLError, OSError):
        return None, b""


def products_digest(base_url):
    """SHA-256 of the product list, or None if it cannot be read."""
    status, body = send(base_url, "GET")
    if status != 200:
        return None
    try:
        products = json.loads(body.decode())["products"]
    except (ValueError, KeyError, TypeError):
        return None
    return hashlib.sha256(json.dumps(products, sort_keys=True).encode()).hexdigest()


def main():
    base_url = sys.argv[1].rstrip("/")
    params = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    attempts = int(params.get("attempts", 1))
    interval = float(params.get("interval_seconds", 0))

    summary = {
        "scenario": "http_method_abuse",
        "target": base_url,
        "endpoint": ENDPOINT,
        "methods": list(METHODS),
        "attempts_sent": 0,
        "refused_405": 0,
        "other": 0,          # anything that was not a 405
        "accepted_2xx": 0,   # the part of "other" that was a 2xx
        "errors": 0,         # the part of "other" that got no answer at all
        "products_unchanged": None,
        "method_control_failed": False,
    }

    before = products_digest(base_url)
    if before is None:
        summary["error"] = "GET %s did not return a product list" % ENDPOINT
        print(json.dumps(summary))
        sys.stderr.write(summary["error"] + "\n")
        return 1

    for i in range(attempts):
        status, _ = send(base_url, METHODS[i % len(METHODS)])
        summary["attempts_sent"] += 1
        if status == 405:
            summary["refused_405"] += 1
        else:
            summary["other"] += 1
            if status is None:
                summary["errors"] += 1
            elif 200 <= status < 300:
                summary["accepted_2xx"] += 1
                break  # the endpoint accepts writes after all: send no more of them
        if interval > 0 and i < attempts - 1:
            time.sleep(interval)

    after = products_digest(base_url)
    summary["products_unchanged"] = None if after is None else after == before
    summary["method_control_failed"] = summary["accepted_2xx"] > 0 or summary["products_unchanged"] is False
    print(json.dumps(summary))

    if summary["method_control_failed"]:
        sys.stderr.write(
            "method control failed: %d of %d requests were accepted, products unchanged: %s\n"
            % (summary["accepted_2xx"], summary["attempts_sent"], summary["products_unchanged"])
        )
        return 2
    if summary["other"] > 0:
        sys.stderr.write(
            "%d of %d requests were not refused with 405\n" % (summary["other"], summary["attempts_sent"])
        )
        return 2
    if summary["products_unchanged"] is None:
        sys.stderr.write("the product list could not be read after the requests\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
