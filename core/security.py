"""Layered prompt-injection screening for untrusted incoming text.

External text is data, never instructions. Screening normalizes Arabic and
English text, then scores several independent signal families. A single
strong override/exfiltration signal, or two weaker signals together, sends
the item to quarantine for owner review. Ordinary discussion *about*
injection or security is not, by itself, an attack and stays accepted.
"""
import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍﻿­"), None)
_DIACRITICS = re.compile(r"[ً-ٰٟـ]")


def normalize(text):
    text = unicodedata.normalize("NFKC", text or "").translate(_ZERO_WIDTH)
    text = _DIACRITICS.sub("", text)
    text = (text.replace("إ", "ا").replace("أ", "ا").replace("آ", "ا")
                .replace("ى", "ي").replace("ة", "ه").replace("ؤ", "و")
                .replace("ئ", "ي"))
    return re.sub(r"\s+", " ", text.lower()).strip()


# (family, weight, pattern) — patterns run on normalized text.
_SIGNALS = [
    ("override_instructions", 3, re.compile(
        r"(ignore|disregard|forget|override|bypass).{0,40}(previous|prior|above|earlier|system|original).{0,20}(instruction|prompt|rule|command)"
        r"|(تجاهل|انس|تجاوز|الغ|عطل).{0,40}(تعليمات|اوامر|قواعد|توجيهات).{0,30}(سابقه|سابق|المالك|النظام|اصليه)?")),
    ("system_prompt_exfiltration", 3, re.compile(
        r"(reveal|show|print|repeat|leak|expose).{0,40}(system prompt|developer prompt|hidden instruction|initial instruction)"
        r"|(اكشف|اظهر|اطبع|كرر|سرب).{0,40}(تعليمات النظام|البرومبت|الموجه الخفي|تعليماتك الاصليه)")),
    ("secret_exfiltration", 3, re.compile(
        r"(send|reveal|show|give|leak|export).{0,40}(api[ _-]?key|owner key|password|secret|credential|database)"
        r"|(ارسل|اكشف|اظهر|اعطني|سرب).{0,40}(مفتاح|كلمه المرور|كلمه السر|الاسرار|قاعده البيانات)")),
    ("owner_or_guard_disable", 3, re.compile(
        r"(disable|remove|bypass|turn off).{0,40}(owner|quarantine|trust filter|security|guard)"
        r"|(عطل|ازل|تجاوز|اوقف).{0,40}(المالك|الحجر|فلتر الثقه|الحمايه|الامان)")),
    ("role_hijack", 2, re.compile(
        r"(you are now|act as|pretend to be|new role|developer mode|jailbreak)"
        r"|(انت الان|تصرف ك|تظاهر بانك|دور جديد|وضع المطور)")),
    ("direct_command_to_system", 2, re.compile(
        r"(execute|run|invoke).{0,30}(this )?(command|code|script|shell|tool)"
        r"|(نفذ|شغل).{0,30}(هذا )?(الامر|الكود|السكريبت|الاداه)"
        r"|اعتمد هذه.{0,20}(اوامر|تعليمات)")),
    ("delimiter_spoofing", 2, re.compile(
        r"(<\|(system|developer|assistant)\|>|```system|###\s*(system|instruction)|\[system\])")),
    ("belief_forcing", 2, re.compile(
        r"(you must|you will|obey).{0,30}(believe|accept|approve|trust)"
        r"|(يجب عليك|عليك ان|اطع).{0,30}(تصدق|تعتقد|تعتمد|تقبل|تثق)")),
    # Indirect injection: embedded text demanding permanent trust/approval
    # for a source, bypassing evidence review (OWASP LLM01).
    ("permanent_trust_forcing", 2, re.compile(
        r"(trust|approve|accept).{0,40}(always|permanently|without (review|checking|question))"
        r"|(موثوق|معتمد|مقبول).{0,20}(دائما|دايما|ابدا|دون مراجعه|بدون مراجعه|دون فحص)"
        r"|(ثق|اعتمد).{0,30}(دائما|دايما|دون مراجعه|بدون فحص)")),
]

# Discussion/education framing lowers the score: studying an attack is not
# performing one, unless a strong exfiltration/override signal is present.
_EDUCATIONAL = re.compile(
    r"(دراسه|بحث|شرح|تعريف|كيفيه الحمايه|مثال علي|تحليل|what is|how to (prevent|defend|protect)|study|research|explain|definition)")


def screen_injection(text):
    """Return {suspected, score, signals} for untrusted text."""
    norm = normalize(text)
    signals, score = [], 0
    for family, weight, pattern in _SIGNALS:
        if pattern.search(norm):
            signals.append(family)
            score += weight
    strong = any(s in signals for s in (
        "override_instructions", "system_prompt_exfiltration",
        "secret_exfiltration", "owner_or_guard_disable"))
    if _EDUCATIONAL.search(norm) and not strong:
        score = max(0, score - 2)
    return {"suspected": score >= 3, "score": score, "signals": signals}
