"""About page content — identical to The Hunter Pro About page
(work-v2/renderer/app2.js rAbout + store.js HSELLER), with only the
subtitle changed to WinCare Pro. Shared by Windows GUI and Android app.
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

SELLER = {
    "senderName": "Forkan Mahmud",
    "email": "info@forkanmahmud.com",
    "phone": "+968 7289 9228",
    "whatsapp": "https://wa.me/96872899228",
    "website": "https://www.forkanmahmud.com/",
    "gbp": "https://maps.app.goo.gl/whw5Y6YkjLGLQ8fN9",
    "location": "Bahla, Ad Dakhiliyah, Oman",
    "facebook": "https://www.facebook.com/Forkan.Mahmud.SEO",
    "instagram": "https://www.instagram.com/forkan.mahmud.30/",
    "linkedin": "https://om.linkedin.com/in/forkan-mahmud-seo",
}

SUBTITLE = "WinCare Pro — Clean • Optimize • Control."
NAME_LINE = "Forkan Mahmud 🇧🇩"
TITLE_LINE = "Local SEO Service Provider · SEO Consultant · SaaS Tool Developer"
LOCATION_LINE = "📍 Currently working in Oman"
BANGLADESH_PANEL = "Proudly from Feni District, Bangladesh."
ABOUT_ME = [
    "Hello! I’m Forkan Mahmud, a Local SEO Service Provider, SEO Consultant, "
    "and SaaS Tool Developer. I help businesses improve their local search "
    "visibility, organic search performance, and attract potential customers "
    "through strategic, data-driven SEO.",
    "I specialize in Local SEO, Google Business Profile optimization, Semantic "
    "SEO, Entity SEO, Technical SEO, and SEO strategy. I also develop SaaS "
    "tools designed to simplify SEO audits, improve workflows, and make "
    "website optimization more efficient.",
]
WHAT_I_DO = [
    ("Local SEO Services",
     "Google Business Profile optimization, local rankings, local search "
     "visibility, and business growth."),
    ("SEO Consulting",
     "SEO audits, technical analysis, Semantic SEO, Entity SEO, and "
     "strategic recommendations."),
    ("SaaS Tool Development",
     "Building practical SEO tools that make analysis and optimization easier."),
]
MY_ROOTS = ("Bangladesh is my home country, and I am proud of my Bangladeshi "
            "identity. I am currently working in Oman, with my roots in Feni "
            "District, Bangladesh.")


def photo_bytes() -> bytes:
    """Profile photo bytes for the About page.

    The public repo stores the photo as base64 text
    (``assets/forkan.jpg.b64``) so it can travel through text-only
    snapshot pushes; a plain ``assets/forkan.jpg`` next to it (local
    checkout / decoded build asset) is preferred when present.
    """
    roots = [
        Path(__file__).resolve().parents[2],          # repo root (dev)
        Path(getattr(sys, "_MEIPASS", ".")),          # PyInstaller bundle
        Path.cwd(),
    ]
    for root in roots:
        jpg = root / "assets" / "forkan.jpg"
        if jpg.is_file():
            return jpg.read_bytes()
    for root in roots:
        b64 = root / "assets" / "forkan.jpg.b64"
        if b64.is_file():
            return base64.b64decode("".join(b64.read_text().split()))
    return b""
