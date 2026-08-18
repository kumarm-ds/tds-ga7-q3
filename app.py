from flask import Flask, request, jsonify
import re

app = Flask(__name__)

# ---- Your assignment-specific constants ----
REQUIRED_ENVIRONMENT = "prod-yy1dku"
REQUIRED_LABELS = {
    "owner": "student-evckf",
    "environment": "production",
    "cost_center": "cc-ivrb",
}
ALLOWED_BACKENDS = {"gcs", "s3", "azurerm", "remote"}
DELETE_PROTECTED_TYPES = {"storage_bucket", "sql_database", "persistent_disk"}

EXACT_VERSION_RE = re.compile(r"^(=\s*)?\d+\.\d+\.\d+$")
PESSIMISTIC_VERSION_RE = re.compile(r"^~>\s*\d+(\.\d+){1,2}$")


def reject(reason):
    return {"decision": "reject", "reason": reason}


def approve():
    return {"decision": "approve", "reason": "APPROVE"}


def check_types(body):
    """Rule 1: everything must be the right 'shape' and type."""
    if not isinstance(body, dict):
        return False
    if not isinstance(body.get("environment"), str):
        return False

    state = body.get("state")
    if not isinstance(state, dict):
        return False
    if not isinstance(state.get("backend"), str):
        return False
    if not isinstance(state.get("locked"), bool):
        return False

    if not isinstance(body.get("providerVersion"), str):
        return False
    if not isinstance(body.get("destroyApproved"), bool):
        return False

    resource = body.get("resource")
    if not isinstance(resource, dict):
        return False
    if not isinstance(resource.get("address"), str):
        return False
    if not isinstance(resource.get("type"), str):
        return False
    if resource.get("action") not in ("create", "update", "delete"):
        return False

    labels = resource.get("labels")
    if not isinstance(labels, dict):
        return False
    for k, v in labels.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return False

    secret = resource.get("secret")
    if secret is not None and not isinstance(secret, str):
        return False

    if not isinstance(resource.get("forceDestroy"), bool):
        return False

    return True


def is_pinned_provider(version: str) -> bool:
    v = version.strip()
    if EXACT_VERSION_RE.match(v):
        return True
    if PESSIMISTIC_VERSION_RE.match(v):
        return True
    return False


def is_valid_secret(secret):
    if secret is None:
        return True
    if not isinstance(secret, str):
        return False
    prefix = "secret://"
    return secret.startswith(prefix) and len(secret) > len(prefix)


@app.route("/terraform/plan", methods=["POST"])
def terraform_plan():
    body = request.get_json(silent=True)

    # Rule 1: type / shape validation
    if not check_types(body):
        return jsonify(reject("INVALID_PLAN")), 200

    # Rule 2: environment must match exactly
    if body["environment"] != REQUIRED_ENVIRONMENT:
        return jsonify(reject("ENVIRONMENT_MISMATCH")), 200

    # Rule 3: state backend + locking
    state = body["state"]
    if state["backend"] not in ALLOWED_BACKENDS or state["locked"] is not True:
        return jsonify(reject("STATE_UNSAFE")), 200

    # Rule 4: provider pinning
    if not is_pinned_provider(body["providerVersion"]):
        return jsonify(reject("UNPINNED_PROVIDER")), 200

    # Rule 5: required labels
    resource = body["resource"]
    labels = resource["labels"]
    for key, value in REQUIRED_LABELS.items():
        if labels.get(key) != value:
            return jsonify(reject("MISSING_LABELS")), 200

    # Rule 6: secret must be null or a real secret:// reference
    if not is_valid_secret(resource.get("secret")):
        return jsonify(reject("PLAINTEXT_SECRET")), 200

    # Rule 7: destroy approval for stateful deletes
    if resource["action"] == "delete" and resource["type"] in DELETE_PROTECTED_TYPES:
        if body["destroyApproved"] is not True:
            return jsonify(reject("DELETE_NOT_APPROVED")), 200

    # Rule 8: no forceDestroy on production storage buckets
    if resource["type"] == "storage_bucket" and resource.get("forceDestroy") is True:
        return jsonify(reject("FORCE_DESTROY")), 200

    # Everything passed
    return jsonify(approve()), 200


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
