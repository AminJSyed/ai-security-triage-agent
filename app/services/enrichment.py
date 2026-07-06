from functools import lru_cache

import requests


CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

FIRST_EPSS_API_URL = "https://api.first.org/data/v1/epss"

REQUEST_TIMEOUT_SECONDS = 10


def _empty_kev_result(cve, status="not_found", error=None):
    result = {
        "source": "cisa_kev",
        "source_status": status,
        "cve": cve,
        "is_known_exploited": False,
        "vendor_project": None,
        "product": None,
        "date_added": None,
        "required_action": None,
        "due_date": None,
    }

    if error:
        result["error"] = error

    return result


def _empty_epss_result(cve, status="not_found", error=None):
    result = {
        "source": "first_epss",
        "source_status": status,
        "cve": cve,
        "epss": None,
        "percentile": None,
        "date": None,
    }

    if error:
        result["error"] = error

    return result


@lru_cache(maxsize=1)
def fetch_kev_catalog():
    response = requests.get(
        CISA_KEV_FEED_URL,
        timeout=REQUEST_TIMEOUT_SECONDS
    )
    response.raise_for_status()
    return response.json()


def get_kev_match(cve):
    if not cve:
        return _empty_kev_result(cve, status="no_cve")

    try:
        catalog = fetch_kev_catalog()
        vulnerabilities = catalog.get("vulnerabilities", [])

        for item in vulnerabilities:
            if item.get("cveID") == cve:
                return {
                    "source": "cisa_kev",
                    "source_status": "ok",
                    "cve": cve,
                    "is_known_exploited": True,
                    "vendor_project": item.get("vendorProject"),
                    "product": item.get("product"),
                    "date_added": item.get("dateAdded"),
                    "required_action": item.get("requiredAction"),
                    "due_date": item.get("dueDate"),
                }

        return _empty_kev_result(cve)

    except requests.RequestException as error:
        return _empty_kev_result(
            cve,
            status="unavailable",
            error=str(error)
        )


def get_epss_score(cve):
    if not cve:
        return _empty_epss_result(cve, status="no_cve")

    try:
        response = requests.get(
            FIRST_EPSS_API_URL,
            params={"cve": cve},
            timeout=REQUEST_TIMEOUT_SECONDS
        )
        response.raise_for_status()

        payload = response.json()
        data = payload.get("data", [])

        if not data:
            return _empty_epss_result(cve)

        item = data[0]

        return {
            "source": "first_epss",
            "source_status": "ok",
            "cve": cve,
            "epss": float(item.get("epss")),
            "percentile": float(item.get("percentile")),
            "date": item.get("date"),
        }

    except (requests.RequestException, ValueError, TypeError) as error:
        return _empty_epss_result(
            cve,
            status="unavailable",
            error=str(error)
        )


def enrich_cve(cve):
    if not cve:
        return None

    return {
        "cve": cve,
        "kev": get_kev_match(cve),
        "epss": get_epss_score(cve),
        "advisory_links": {
            "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "cisa_kev_catalog": (
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
            ),
        },
    }
