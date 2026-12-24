#!/usr/bin/env python3
"""Operator-only provisioning of the empty private Pépouz’ Filter Lab state store.

No tokens, keys, uploads, publication, billing changes or primary-repo writes.
Default is read-only. Uses the user's existing authenticated GitHub CLI.
"""
import argparse
import json
import re
import subprocess
import sys

OWNER = "aurelien8485838"
NAME = "Pepouz-Filter-Lab-State"
FULL = f"{OWNER}/{NAME}"
REPO = f"repos/{FULL}"
DESCRIPTION = "Pepouz Filter Lab - private encrypted state only"
TAG = "filter-lab-state-v1"
# Name already carried by the private state release: compared with it, never rename.
TITLE = "Filter Lab encrypted state (unpublished)"
BODY = "Reserved for encrypted state backups. Never publish this draft."


class Refused(Exception):
    """Deliberately non-sensitive error messages only."""


def parse_response(stdout, returncode):
    # gh --include prints a status line and headers even for API errors.
    # Refuse unknown output instead of treating arbitrary failures as HTTP 404.
    header, separator, body = stdout.replace("\r\n", "\n").partition("\n\n")
    match = re.fullmatch(r"HTTP/\d(?:\.\d)? (\d{3})(?: .*)?", header.split("\n", 1)[0])
    if not separator or not match:
        raise Refused("Réponse GitHub non vérifiable (connexion/CLI).")
    status = int(match.group(1))
    if (returncode == 0) != (200 <= status < 300):
        raise Refused("Statut GitHub CLI incohérent.")
    if not 200 <= status < 300:
        return status, None
    if not body.strip():
        return status, None
    try:
        return status, json.loads(body)
    except ValueError:
        raise Refused("Réponse JSON GitHub invalide.") from None


def api(method, endpoint, payload=None):
    command = ["gh", "api", "--hostname", "github.com", "--include",
               "--method", method, "-H", "Accept: application/vnd.github+json",
               "-H", "X-GitHub-Api-Version: 2022-11-28", endpoint]
    if payload is not None:
        command += ["--input", "-"]
    try:
        result = subprocess.run(command, input=json.dumps(payload) if payload is not None else "",
                                capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused("GitHub CLI indisponible ou délai dépassé; ne pas relancer à l'aveugle.") from None
    return parse_response(result.stdout, result.returncode)


def expect(call, method, endpoint, status, payload=None):
    actual, value = call(method, endpoint, payload)
    if actual != status:
        raise Refused(f"Opération {method} refusée (HTTP {actual}); vérifier les droits et l'état.")
    return value


def check_repo(repo):
    if not isinstance(repo, dict) or (
        repo.get("full_name") != FULL or repo.get("private") is not True
        or repo.get("visibility") != "private" or repo.get("fork") is not False
        or repo.get("archived") is not False or repo.get("disabled") is not False
        or repo.get("description") != DESCRIPTION
        or repo.get("has_pages") is not False
        or repo.get("permissions", {}).get("admin") is not True
        or not isinstance(repo.get("default_branch"), str)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", repo["default_branch"])
    ):
        raise Refused("Dépôt inattendu, non privé, non dédié, non administrable ou Pages actif.")


def inspect_empty(call, repo):
    check_repo(repo)
    branch = repo["default_branch"]
    contents = expect(call, "GET", f"{REPO}/contents?ref={branch}", 200)
    if not isinstance(contents, list) or len(contents) != 1 or (
        contents[0].get("name") != "README.md" or contents[0].get("type") != "file"
    ):
        raise Refused("Le dépôt doit contenir uniquement le README initial.")
    status, _ = call("GET", f"{REPO}/pages", None)
    if status != 404:
        raise Refused("Absence de Pages non confirmée.")
    actions = expect(call, "GET", f"{REPO}/actions/permissions", 200)
    if not isinstance(actions, dict) or type(actions.get("enabled")) is not bool:
        raise Refused("État Actions invérifiable.")
    releases = expect(call, "GET", f"{REPO}/releases?per_page=100", 200)
    if not isinstance(releases, list) or len(releases) > 1:
        raise Refused("Historique de releases inattendu.")
    draft_id = None
    if releases:
        draft = releases[0]
        if (draft.get("draft") is not True or draft.get("tag_name") != TAG
                or draft.get("name") != TITLE or draft.get("body") != BODY
                or draft.get("prerelease") is not False
                or draft.get("assets") != [] or type(draft.get("id")) is not int
                or draft["id"] <= 0):
            raise Refused("Brouillon inattendu ou mémoire déjà initialisée; aucune modification.")
        draft_id = draft["id"]
    return actions["enabled"], draft_id


def provision(call=api, apply=False):
    user = expect(call, "GET", "user", 200)
    if not isinstance(user, dict) or user.get("login") != OWNER:
        raise Refused("Compte GitHub incorrect; compte propriétaire requis.")
    if not isinstance(user.get("plan"), dict) or user["plan"].get("name") != "free":
        raise Refused("Plan Free non confirmé par GitHub; aucune création.")
    status, repo = call("GET", REPO, None)
    if status == 404:
        if not apply:
            return {"status": "CREATE_REQUIRED", "repository": FULL, "writes": False}
        expect(call, "POST", "user/repos", 201, {
            "name": NAME, "description": DESCRIPTION, "private": True,
            "auto_init": True, "has_issues": False, "has_projects": False, "has_wiki": False,
        })
        repo = expect(call, "GET", REPO, 200)
    elif status != 200:
        raise Refused(f"Accès au dépôt non confirmé (HTTP {status}).")
    enabled, draft_id = inspect_empty(call, repo)
    if not apply:
        return {"status": "READY_EMPTY" if not enabled and draft_id else "SETUP_REQUIRED",
                "repository": FULL, "release_id": draft_id, "actions_enabled": enabled,
                "writes": False}
    if enabled:
        expect(call, "PUT", f"{REPO}/actions/permissions", 204, {"enabled": False})
        enabled, draft_id = inspect_empty(call, expect(call, "GET", REPO, 200))
        if enabled:
            raise Refused("Actions toujours actives; aucun brouillon créé.")
    if draft_id is None:
        created = expect(call, "POST", f"{REPO}/releases", 201, {
            "tag_name": TAG, "target_commitish": repo["default_branch"],
            "name": TITLE, "body": BODY, "draft": True, "prerelease": False,
            "generate_release_notes": False,
        })
        if not isinstance(created, dict) or type(created.get("id")) is not int:
            raise Refused("Identifiant de brouillon indéterminé; contrôler avant reprise.")
        draft_id = created["id"]
    enabled, verified = inspect_empty(call, expect(call, "GET", REPO, 200))
    if enabled or verified != draft_id:
        raise Refused("Vérification finale incomplète; contrôler avant reprise.")
    return {"status": "READY_EMPTY", "repository": FULL, "release_id": verified,
            "actions_enabled": False, "pages_enabled": False, "private": True,
            "remote_state_enabled": False, "publication": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Autorise seulement la préparation du dépôt dédié.")
    args = parser.parse_args()
    try:
        report = provision(apply=args.apply)
    except Refused as exc:
        print(f"REFUSÉ : {exc}", file=sys.stderr)
        return 2
    except (AttributeError, KeyError, TypeError, IndexError):
        print("REFUSÉ : structure inattendue de réponse GitHub.", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
