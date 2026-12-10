import hashlib


SIGNED_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def request_signature(method, path, query, body, token):
    method = method.upper()
    if method not in SIGNED_BODY_METHODS:
        body = b""

    signature = hashlib.sha256()
    signature.update(method.encode("utf-8"))
    signature.update(b"\n")
    signature.update(path.encode("utf-8"))
    signature.update(b"\n")
    signature.update(query)
    signature.update(b"\n")
    signature.update(body)
    signature.update(token.encode("utf-8"))
    return signature.digest()
