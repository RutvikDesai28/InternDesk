
from datetime import datetime, timezone
import whois


def get_domain_age_months(domain: str) -> int:
    try:
        if not domain or not domain.strip():
            return 0

        domain_info = whois.whois(domain.strip())
        creation_date = domain_info.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0] if creation_date else None

        if not creation_date:
            return 0

        if creation_date.tzinfo is not None:
            current_date = datetime.now(timezone.utc)
            creation_date = creation_date.astimezone(timezone.utc)
        else:
            current_date = datetime.now()

        age_days = (current_date - creation_date).days

        return max(0, age_days // 30)

    except (whois.parser.PywhoisError, ValueError, TypeError, AttributeError, OSError):
        return 0

    except Exception:
        return 0

