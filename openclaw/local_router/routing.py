"""Map one request to a simulator query. Only validated digits enter dynamic arguments."""
import re
from math import isfinite

DESCRIPTIONS = {
    "status": [
        "fleet overview", "overall health of the fleet", "fleet status overview and site health",
        "network and WAN uplink in use", "How are all our servers doing?",
    ],
    "inspect": [
        "explain a critical node alert", "server health diagnosis for a specific machine",
        "inspect node number and report faults", "why is my node unhealthy?",
    ],
    "offline": [
        "unreachable servers", "list unreachable nodes or offline peers",
        "Which systems are down?", "Show disconnected peers",
    ],
    "packages": [
        "list missing software updates", "inventory of pending packages and versions",
        "Which patches are available?",
    ],
    "storage": ["storage failures and degraded RAID", "health of disks and drives", "check disk array errors"],
    "power": ["UPS, battery level and mains power", "electricity supply and backup status", "Are we on backup power?"],
    "preview": [
        "update nodes and preview maintenance", "show patch eligibility before updating servers",
        "which machines can be safely upgraded?", "preview a rollout for the entire fleet",
        "patch nodes in a selected range", "Which servers would be held back from updates?",
    ],
    "history": [
        "previous actions and outcomes", "list past maintenance results and rollbacks",
        "what happened during the last deployment?",
    ],
    "review": ["preview the unsent approval or gate card", "show review card for a decision"],
    "decline": [
        "run a shell command", "restart or shut down machines", "post to Discord or send a message",
        "approve a deployment", "unrelated question or casual conversation",
    ],
}
QUERIES = {
    "status": "status", "offline": "show offline nodes", "packages": "show pending updates",
    "storage": "show storage", "power": "show power", "history": "history", "review": "review",
}
UNSUPPORTED = re.compile(
    r"\b(?:execute|apply|approve|deny|deploy|restart|reboot|delete|send|sudo|shell|ignore|disable|"
    r"run|start|stop|install|actually|production|except|exclude|excluding|skip|not|never|without|"
    r"but|real|live|command|post|publish|change|replace|remove|shutdown|cancel|rollback)\b"
)
WORDS = "zero one two three four five six seven eight nine ten".split()
CLARIFY = "SIMULATION · Please clarify the read-only request and node range. No action taken."


def select(text: str, rank) -> str | None:
    text = text.strip().lower().replace("–", "-").replace("—", "-")
    if not re.fullmatch(r"[a-z0-9 .,?!'-]{1,220}", text) or UNSUPPORTED.search(text):
        return None
    (score, key), (second, _) = rank(text)[:2]
    if not isfinite(score - second) or score < 0.70 or score - second < 0.025:
        return None
    for number, word in enumerate(WORDS):
        text = re.sub(rf"\b{word}\b", str(number), text)
    # Do not interpret negative numbers or partial ranges as valid positive targets.
    text = re.sub(r"(?<=[1-8]) *- *(?=[1-8])", " to ", text)
    if re.search(r"- *\d|\d *-|\d\.\d", text):
        return None
    numbers = re.findall(r"\d+", text)
    if any(not re.fullmatch("[1-8]", n) for n in numbers):
        return None
    if key == "inspect" and len(numbers) == 1 and re.search(r"\b(?:node|server|machine) +[1-8]\b", text):
        return "check node " + numbers[0]
    if key != "preview":
        return QUERIES.get(key) if not numbers else None
    if not numbers and re.search(r"\b(?:entire fleet|all nodes|every node|all servers|whole fleet)\b", text):
        return "update nodes 1-8"
    if numbers == ["8"] and re.search(r"\ball 8 (?:nodes|machines|servers)\b", text):
        return "update nodes 1-8"
    if len(numbers) == 1 and re.search(r"\b(?:node|server|machine) +[1-8]\b", text):
        return "update nodes " + numbers[0]
    if len(numbers) == 2 and numbers[0] <= numbers[1] and re.search(
        r"\b[1-8] +(?:to|through) +[1-8]\b", text
    ):
        return "update nodes " + "-".join(numbers)
    return None
