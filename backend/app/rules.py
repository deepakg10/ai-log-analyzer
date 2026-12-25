"""Known problems, how to recognise them and what to do about them."""

import re
from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    steps: tuple[str, ...]
    any_level: bool = False  # also match lines logged as INFO or DEBUG


def _rule(id: str, title: str, category: str, severity: str, pattern: str, *steps: str,
          any_level: bool = False) -> Rule:  # fmt: skip
    return Rule(id, title, category, severity, re.compile(pattern, re.I), steps, any_level)


# Order matters: the first rule that matches an entry wins, so specific rules come first.
RULES: tuple[Rule, ...] = (
    _rule(
        "sql-injection", "Possible SQL injection attempt", "Security", "critical",
        r"(?:\b|%20)union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select\b|(?:'|%27)(?:\s|\+|%20)*or(?:\s|\+|%20)+"
        r"(?:'|%27)?1(?:'|%27)?=(?:'|%27)?1|;(?:\s|\+|%20)*drop(?:\s|\+|%20)+table",
        "Confirm the affected endpoint uses parameterised queries.",
        "Check database logs for unusual queries at the same time.",
        "Block the source address if the requests continue.",
        any_level=True,
    ),
    _rule(
        "path-traversal", "Path traversal or file probing", "Security", "high",
        r"(?:\.\./|\.\.%2f|%2e%2e(?:/|%2f)){2,}|/etc/passwd|GET /\.(?:env|git)\b",
        "Check that these requests were refused, not answered with status 200.",
        "Keep .env and .git outside the web root.",
        "Resolve user-supplied paths and reject any outside the allowed folder.",
        any_level=True,
    ),
    _rule(
        "out-of-memory", "Out of memory", "Memory", "critical",
        r"out ?of ?memory|oom[- ]?kill|cannot allocate memory|heap out of memory|\bMemoryError\b",
        "Compare the memory limit with real usage at the time of the failure.",
        "Look for a leak: does memory climb steadily until the crash?",
        "Process large data in batches or streams rather than loading it all at once.",
        any_level=True,
    ),
    _rule(
        "disk-full", "Disk full", "Disk", "critical",
        r"no space left on device|\bENOSPC\b|disk (?:is )?full|disk quota exceeded",
        "Find what is using the space with: du -xh / | sort -h | tail",
        "Rotate or compress old logs and clear temporary files.",
        "Add an alert for disk usage above 80%.",
        any_level=True,
    ),
    _rule(
        "db-pool", "Database connections used up", "Database", "high",
        r"too many (?:connections|clients)|(?:connection )?pool (?:is )?(?:exhausted|timeout|limit)"
        r"|QueuePool limit|remaining connection slots",
        "Check that every code path returns its connection to the pool.",
        "Compare pool size times the number of app instances with the database limit.",
        "Look for slow queries holding connections open.",
    ),
    _rule(
        "db-deadlock", "Database deadlock or lock timeout", "Database", "high",
        r"deadlock|lock wait timeout|could not obtain lock",
        "Update rows in the same order in every transaction.",
        "Keep transactions short and retry the ones that lose a deadlock.",
    ),
    _rule(
        "db-connection", "Database unreachable", "Database", "critical",
        r"\A(?=[\s\S]*(?:postgres|mysql|mariadb|mongo|redis|database|\bdb\b|psycopg|sqlalchemy))"
        r"(?=[\s\S]*(?:connection (?:refused|reset|failed|closed)|could not connect|can't connect"
        r"|ECONNREFUSED|server closed the connection))",
        "Check that the database is running and accepting connections.",
        "Verify the host, port and firewall rules from the application server.",
        "Retry with a growing delay so short outages recover on their own.",
    ),
    _rule(
        "tls", "TLS certificate problem", "Network", "high",
        r"certificate (?:verify failed|has expired|is not yet valid)"
        r"|SSL ?(?:Error|HandshakeException)|self[- ]signed certificate|x509:",
        "Check the certificate expiry date and its full chain.",
        "Update the CA certificates on the client machine.",
        "Fix the certificate. Do not turn off verification.",
    ),
    _rule(
        "dns", "Host name could not be resolved", "Network", "high",
        r"\bENOTFOUND\b|\bEAI_AGAIN\b|name or service not known"
        r"|temporary failure in name resolution|no such host|UnknownHostException",
        "Check the host name for typos in your configuration.",
        "Test it from the same machine or container with: nslookup <host>",
    ),
    _rule(
        "login-failed", "Failed logins", "Security", "medium",
        r"(?:failed|invalid) (?:password|login|credentials)|authentication fail(?:ed|ure)"
        r"|login failed|invalid user \S",
        "Check whether the failures come from one address or many.",
        "Limit login attempts and turn on multi-factor sign-in.",
        any_level=True,
    ),
    _rule(
        "permission", "Permission denied", "Access", "medium",
        r"permission denied|\bEACCES\b|access (?:is )?denied|operation not permitted",
        "Check the file owner and the user the service runs as.",
        "Grant only the access that is needed; avoid chmod 777.",
    ),
    _rule(
        "timeout", "Requests timing out", "Performance", "high",
        r"timed? ?out|\bETIMEDOUT\b|deadline exceeded|\bHTTP 504\b",
        "Find out which downstream service is slow at these times.",
        "Set explicit timeouts and add retries for safe operations.",
    ),
    _rule(
        "connection", "Connection refused or dropped", "Network", "high",
        r"connection (?:refused|reset|aborted)|\bECONN(?:REFUSED|RESET)\b|broken pipe"
        r"|\bHTTP 50[23]\b",
        "Check that the target service is running and listening on the expected port.",
        "Look for restarts or deployments at the same time.",
    ),
    _rule(
        "rate-limited", "Rate limit reached", "Performance", "medium",
        r"rate limit|too many requests|\bHTTP 429\b",
        "Wait for the time given in the Retry-After header before retrying.",
        "Cache repeated calls or spread them over time.",
    ),
    _rule(
        "missing-module", "Missing dependency", "Configuration", "high",
        r"ModuleNotFoundError|No module named|Cannot find module|ClassNotFoundException",
        "Install the dependency and make sure it is in your lock file.",
        "Confirm the deployment runs the install step.",
    ),
    _rule(
        "config", "Missing or invalid configuration", "Configuration", "high",
        r"(?:missing|undefined|invalid) (?:required )?(?:environment variable|env(?:ironment)? var"
        r"|config(?:uration)?|setting)|environment variable \S+ (?:is )?(?:not set|missing)",
        "Compare the deployed settings with your .env.example file.",
        "Check required settings at startup so problems show immediately.",
    ),
    _rule(
        "null-reference", "Null or undefined value used", "Application", "medium",
        r"NullPointerException|'NoneType' object|Cannot read propert(?:y|ies) of (?:null|undefined)"
        r"|null pointer dereference|undefined is not",
        "Open the first line of your own code in the stack trace.",
        "Validate the value where it enters the function and add a test for the empty case.",
    ),
    _rule(
        "server-error", "Server errors returned to users", "Application", "high",
        r"\bHTTP 5\d\d\b|internal server error",
        "Match these times with the application log to find the exception.",
        "Check whether one URL causes most of the errors.",
    ),
    _rule(
        "not-found", "Pages or resources not found", "Application", "low",
        r"\bHTTP 404\b",
        "Fix broken links or add redirects for moved pages.",
        "Many different missing paths from one address usually means a scanner.",
    ),
)  # fmt: skip


def match_rule(message: str, level: str) -> Rule | None:
    serious = level in ("WARNING", "ERROR", "CRITICAL")
    text = message[:4_000]
    for rule in RULES:
        if (serious or rule.any_level) and rule.pattern.search(text):
            return rule
    return None
