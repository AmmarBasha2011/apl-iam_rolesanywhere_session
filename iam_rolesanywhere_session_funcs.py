"""مولّد تلقائياً — مكتبة iam_rolesanywhere_session لـ APL.

مكتبة iam_rolesanywhere_session للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية iam_rolesanywhere_session، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

IAM_ROLESANYWHERE_SESSION_FUNCS = {
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيجنير": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSigner",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيجنير_أضف_اوث": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSigner.add_auth",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيجنير_سكوب": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSigner.scope",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيجنير_سيجناتور": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSigner.signature",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيجنير_نص_إلى_سيجن": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSigner.string_to_sign",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيسيون": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSession",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيسيون_جلب_ريفريشابل_كريدينتيالس": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSession.get_refreshable_credentials",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_روليس_انيوهير_سيسيون_جلب_سيسيون": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMRolesAnywhereSession.get_session",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_IAM_كريدينتيالس": "iam_rolesanywhere_session.iam_rolesanywhere_session.IAMCredentials",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_اديتيونال_بروكسي_إعداد": "iam_rolesanywhere_session.iam_rolesanywhere_session.AdditionalProxyConfig",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_بروكسي_إعداد": "iam_rolesanywhere_session.iam_rolesanywhere_session.ProxyConfig",
    "يام_روليسانيوهير_سيسيون_يكسيبتيونس_IAM_روليس_انيوهير_خطأ": "iam_rolesanywhere_session.exceptions.IAMRolesAnywhereError",
    "يام_روليسانيوهير_سيسيون_يكسيبتيونس_كريدينتيالس_ريتريفال_خطأ": "iam_rolesanywhere_session.exceptions.CredentialsRetrievalError",
    "يام_روليسانيوهير_سيسيون_يكسيبتيونس_ونسوبورتيد_بريفات_مفتاح_خطأ": "iam_rolesanywhere_session.exceptions.UnsupportedPrivateKeyError",
    "يام_روليسانيوهير_سيسيون_يكسيبتيونس_ونسوبورتيد_فيبس_يندبوينت_خطأ": "iam_rolesanywhere_session.exceptions.UnsupportedFipsEndpointError",
    "يام_روليسانيوهير_سيسيون_يكسيبتيونس_ينفاليد_سيسيون_دوراتيون_خطأ": "iam_rolesanywhere_session.exceptions.InvalidSessionDurationError",
}

IAM_ROLESANYWHERE_SESSION_CONSTS = {
    "يام_روليسانيوهير_سيسيون_MAX_سيسيون_دوراتيون": "iam_rolesanywhere_session.MAX_SESSION_DURATION",
    "يام_روليسانيوهير_سيسيون_MIN_سيسيون_دوراتيون": "iam_rolesanywhere_session.MIN_SESSION_DURATION",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_MAX_سيسيون_دوراتيون": "iam_rolesanywhere_session.iam_rolesanywhere_session.MAX_SESSION_DURATION",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_MIN_سيسيون_دوراتيون": "iam_rolesanywhere_session.iam_rolesanywhere_session.MIN_SESSION_DURATION",
    "يام_روليسانيوهير_سيسيون_يام_روليسانيوهير_سيسيون_SIGV4_تيميستامب": "iam_rolesanywhere_session.iam_rolesanywhere_session.SIGV4_TIMESTAMP",
}

IMPORT_MODULES = ['iam_rolesanywhere_session', 'iam_rolesanywhere_session.exceptions', 'iam_rolesanywhere_session.iam_rolesanywhere_session']
IMPORT_CHECK = r"(?<![\w.])(?:iam_rolesanywhere_session)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

IAM_ROLESANYWHERE_SESSION_HELP = [
    "# iam_rolesanywhere_session - مكتبة iam_rolesanywhere_session للغة APL",
]

_IAM_ROLESANYWHERE_SESSION_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _iam_rolesanywhere_session_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in IAM_ROLESANYWHERE_SESSION_CONSTS:
        return IAM_ROLESANYWHERE_SESSION_CONSTS[word]
    if word in IAM_ROLESANYWHERE_SESSION_FUNCS:
        return IAM_ROLESANYWHERE_SESSION_FUNCS[word] + (open_paren or "")
    return match.group(0)


def IAM_ROLESANYWHERE_SESSION_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _IAM_ROLESANYWHERE_SESSION_TOKEN.sub(_iam_rolesanywhere_session_replace, text)
