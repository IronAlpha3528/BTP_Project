import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

# ── Paths ──────────────────────────────────────────────────────────────────────
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
OUTPUT_PATH = os.path.join(PROJECT_ROOT, "Smart_Contract_Auditor_Presentation.pptx")

# ── Color Palette ──────────────────────────────────────────────────────────────
NAVY       = RGBColor(0x0B, 0x0E, 0x1A)
DARK_BG    = RGBColor(0x10, 0x14, 0x25)
TEAL       = RGBColor(0x00, 0xD4, 0xAA)
CYAN       = RGBColor(0x00, 0xBC, 0xD4)
PURPLE     = RGBColor(0x9C, 0x27, 0xB0)
GOLD       = RGBColor(0xFF, 0xD5, 0x4F)
RED        = RGBColor(0xFF, 0x45, 0x45)
WHITE      = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT_GRAY = RGBColor(0xBB, 0xBB, 0xCC)
MID_GRAY   = RGBColor(0x88, 0x88, 0x99)
ORANGE     = RGBColor(0xFF, 0x98, 0x00)
GREEN      = RGBColor(0x4C, 0xAF, 0x50)
BLUE       = RGBColor(0x42, 0xA5, 0xF5)

prs = Presentation()
prs.slide_width  = Inches(13.333)
prs.slide_height = Inches(7.5)
W = prs.slide_width
H = prs.slide_height

def set_slide_bg(slide, color):
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color

def add_text_box(slide, left, top, width, height, text, font_size=18,
                 color=WHITE, bold=False, alignment=PP_ALIGN.LEFT,
                 font_name="Calibri", is_bullet=False):
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = text
    p.font.size = Pt(font_size)
    p.font.color.rgb = color
    p.font.bold = bold
    p.font.name = font_name
    p.alignment = alignment
    if is_bullet:
        p.level = 0
    return txBox

def add_para(text_frame, text, font_size=16, color=LIGHT_GRAY, bullet=False):
    p = text_frame.add_paragraph()
    p.text = text
    p.font.size = Pt(font_size)
    p.font.color.rgb = color
    if bullet:
        p.level = 0
    return p

def add_shape_box(slide, left, top, width, height, fill_color, border_color=None):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    if border_color:
        shape.line.color.rgb = border_color
        shape.line.width = Pt(1.5)
    else:
        shape.line.fill.background()
    return shape

def add_arrow(slide, x, y, width, height, color=TEAL, direction="right"):
    shape_type = MSO_SHAPE.RIGHT_ARROW
    if direction == "down": shape_type = MSO_SHAPE.DOWN_ARROW
    elif direction == "left": shape_type = MSO_SHAPE.LEFT_ARROW
    elif direction == "up": shape_type = MSO_SHAPE.UP_ARROW
    
    arrow = slide.shapes.add_shape(shape_type, x, y, width, height)
    arrow.fill.solid()
    arrow.fill.fore_color.rgb = color
    arrow.line.fill.background()
    return arrow

def add_accent_line(slide, top, color=TEAL, width_inches=2):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), top, Inches(width_inches), Pt(3))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    return shape

def section_title_slide(title, subtitle=""):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_bg(slide, NAVY)
    add_accent_line(slide, Inches(3.0), TEAL, 3)
    add_text_box(slide, Inches(0.8), Inches(2.0), Inches(11), Inches(1.2),
                 title, font_size=40, color=WHITE, bold=True)
    if subtitle:
        add_text_box(slide, Inches(0.8), Inches(3.2), Inches(10), Inches(0.8),
                     subtitle, font_size=20, color=LIGHT_GRAY)
    return slide

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 1 — TITLE SLIDE
# ═══════════════════════════════════════════════════════════════════════════════
slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, NAVY)

# Draw an abstract geometric grid for technical appeal instead of AI illustration
for i in range(14):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(i), Inches(0), Pt(1), Inches(7.5))
    shape.fill.solid()
    shape.fill.fore_color.rgb = RGBColor(0x15, 0x19, 0x2C)
    shape.line.fill.background()
for i in range(8):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(i), Inches(13.3), Pt(1))
    shape.fill.solid()
    shape.fill.fore_color.rgb = RGBColor(0x15, 0x19, 0x2C)
    shape.line.fill.background()

add_text_box(slide, Inches(0.8), Inches(1.5), Inches(11), Inches(1.5),
             "Smart Contract Agentic Auditor", font_size=48, color=WHITE, bold=True)
add_accent_line(slide, Inches(3.0), TEAL, 4)
add_text_box(slide, Inches(0.8), Inches(3.3), Inches(11), Inches(1.0),
             "Multi-Agent Security Architecture & Automated Remediation",
             font_size=24, color=LIGHT_GRAY)
add_text_box(slide, Inches(0.8), Inches(4.5), Inches(11), Inches(1.0),
             "Based on GenSecAI-Ops Architecture | SEDE 2025 Standard",
             font_size=16, color=MID_GRAY)

# Technical Block Graphic on Title
add_shape_box(slide, Inches(0.8), Inches(5.8), Inches(2.0), Inches(0.5), RGBColor(0x15, 0x19, 0x2C), TEAL)
add_text_box(slide, Inches(0.9), Inches(5.9), Inches(1.8), Inches(0.3), "OWASP Framework", font_size=12, color=TEAL, alignment=PP_ALIGN.CENTER, bold=True)
add_shape_box(slide, Inches(3.0), Inches(5.8), Inches(2.0), Inches(0.5), RGBColor(0x15, 0x19, 0x2C), PURPLE)
add_text_box(slide, Inches(3.1), Inches(5.9), Inches(1.8), Inches(0.3), "Gemini 2.5 Logic", font_size=12, color=PURPLE, alignment=PP_ALIGN.CENTER, bold=True)
add_shape_box(slide, Inches(5.2), Inches(5.8), Inches(2.0), Inches(0.5), RGBColor(0x15, 0x19, 0x2C), GOLD)
add_text_box(slide, Inches(5.3), Inches(5.9), Inches(1.8), Inches(0.3), "CVSS Scoring", font_size=12, color=GOLD, alignment=PP_ALIGN.CENTER, bold=True)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 2 — PROBLEM EXPLANATION
# ═══════════════════════════════════════════════════════════════════════════════
slide = section_title_slide("The Problem Architecture", "Why Standard Audits Fail on Scale")

slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.4), Inches(11), Inches(0.8),
             "Technical Limitations of Current Auditing", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(1.0), RED, 2)

problems = [
    ("Computational State Explosion", "Symbolic execution tools like Mythril suffer from path explosion, making depth scanning impossible for large interdependent smart contracts."),
    ("Lack of Semantic Context", "AST parsers (Slither, Aderyn) excel at syntax, but fundamentally cannot understand economic 'business logic' like oracle sandwich attacks or flash loan governance takeovers."),
    ("Human Bottlenecks", "Manual line-by-line review processes take ~3 weeks and fail to scale linearly with the accelerating deployment of DeFi protocols."),
    ("High False Positives", "Regex/Pattern auditing traditionally outputs massive generalized logs, resulting in alert fatigue and obscured critical zero-days."),
]

y_pos = Inches(1.5)
for title, text in problems:
    add_shape_box(slide, Inches(0.8), y_pos, Inches(11.5), Inches(1.1), RGBColor(0x1A, 0x1E, 0x30), RED)
    add_text_box(slide, Inches(1.0), y_pos + Inches(0.15), Inches(3.5), Inches(0.8), title, font_size=18, color=RED, bold=True)
    tf = add_text_box(slide, Inches(4.5), y_pos + Inches(0.2), Inches(7.5), Inches(0.8), "", font_size=14).text_frame
    tf.clear()
    p = add_para(tf, text, font_size=15, color=LIGHT_GRAY, bullet=True)
    y_pos += Inches(1.3)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 3 — SOLUTION EXPLANATION
# ═══════════════════════════════════════════════════════════════════════════════
slide = section_title_slide("Solution Architecture", "A Unified Multi-Agent Framework")

slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.4), Inches(11), Inches(0.8),
             "GenSecAI-Ops: Processing Flow", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(1.0), TEAL, 2)

# Centralized Diagram Instead of AI Art
y_diag = Inches(1.8)
box_w = Inches(2.2)
box_h = Inches(1.4)
spacing_x = Inches(3.0)

# Diagram Flow: Ingest -> Router -> Models -> Output
add_shape_box(slide, Inches(0.8), Inches(3.0), Inches(1.8), Inches(1.0), RGBColor(0x15, 0x19, 0x2C), WHITE)
add_text_box(slide, Inches(0.9), Inches(3.3), Inches(1.6), Inches(0.4), "Solidity Source Input", font_size=14, color=WHITE, alignment=PP_ALIGN.CENTER, bold=True)

add_arrow(slide, Inches(2.7), Inches(3.4), Inches(0.5), Inches(0.2), TEAL, "right")

# Router Box
add_shape_box(slide, Inches(3.3), Inches(1.5), Inches(2.2), Inches(4.0), RGBColor(0x1A, 0x1E, 0x30), TEAL)
add_text_box(slide, Inches(3.4), Inches(1.7), Inches(2.0), Inches(0.5), "Agent Orchestrator", font_size=16, color=TEAL, alignment=PP_ALIGN.CENTER, bold=True)
add_text_box(slide, Inches(3.4), Inches(2.2), Inches(2.0), Inches(3.0), "▹ Distributes task\n▹ Manages rate limits\n▹ Handles asynchronous threads", font_size=12, color=LIGHT_GRAY)

add_arrow(slide, Inches(5.6), Inches(2.0), Inches(0.8), Inches(0.15), PURPLE, "right")
add_arrow(slide, Inches(5.6), Inches(3.4), Inches(0.8), Inches(0.15), CYAN, "right")
add_arrow(slide, Inches(5.6), Inches(4.8), Inches(0.8), Inches(0.15), GOLD, "right")

# Node Agents
add_shape_box(slide, Inches(6.5), Inches(1.6), box_w, Inches(0.8), RGBColor(0x15, 0x19, 0x2C), PURPLE)
add_text_box(slide, Inches(6.6), Inches(1.8), box_w-0.2, Inches(0.5), "Semantic Context Model", font_size=13, color=WHITE, alignment=PP_ALIGN.CENTER, bold=True)

add_shape_box(slide, Inches(6.5), Inches(3.0), box_w, Inches(0.8), RGBColor(0x15, 0x19, 0x2C), CYAN)
add_text_box(slide, Inches(6.6), Inches(3.2), box_w-0.2, Inches(0.5), "Static Regex Engine", font_size=13, color=WHITE, alignment=PP_ALIGN.CENTER, bold=True)

add_shape_box(slide, Inches(6.5), Inches(4.4), box_w, Inches(0.8), RGBColor(0x15, 0x19, 0x2C), GOLD)
add_text_box(slide, Inches(6.6), Inches(4.6), box_w-0.2, Inches(0.5), "Exploitation RAG", font_size=13, color=WHITE, alignment=PP_ALIGN.CENTER, bold=True)

# Converge Vector
add_arrow(slide, Inches(8.8), Inches(2.0), Inches(0.8), Inches(0.15), TEAL, "right")
add_arrow(slide, Inches(8.8), Inches(3.4), Inches(0.8), Inches(0.15), TEAL, "right")
add_arrow(slide, Inches(8.8), Inches(4.8), Inches(0.8), Inches(0.15), TEAL, "right")

# Result Compiler
add_shape_box(slide, Inches(9.7), Inches(2.5), Inches(2.5), Inches(2.0), RGBColor(0x1A, 0x1E, 0x30), GREEN)
add_text_box(slide, Inches(9.8), Inches(2.7), Inches(2.3), Inches(0.5), "Remediation Engine", font_size=16, color=GREEN, alignment=PP_ALIGN.CENTER, bold=True)
add_text_box(slide, Inches(9.8), Inches(3.3), Inches(2.3), Inches(1.0), "▹ Deduplicates CVSS\n▹ Generates patch code\n▹ Exports JSON Audit", font_size=12, color=LIGHT_GRAY)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 4 — HOW IT WORKS
# ═══════════════════════════════════════════════════════════════════════════════
slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.3), Inches(11), Inches(0.7),
             "Technical State Machine & Node Flow", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(0.95), TEAL, 2)

# Create a timeline / flowchart of the sequence with MSO arrows
steps = [
    ("Static Pipeline", "AST parsing, SWC checks", BLUE),
    ("RAG Pipeline", "Vector DB similarity search", GREEN),
    ("Semantic Pipeline", "Gemini neural logic assessment", PURPLE),
    ("Exploit Sandbox", "PoC generation verification", RED),
    ("Remediation", "AST modification, Patch push", TEAL),
]

x_off = Inches(0.5)
for i, (name, label, color) in enumerate(steps):
    add_shape_box(slide, x_off, Inches(2.0), Inches(2.1), Inches(1.5), RGBColor(0x15, 0x19, 0x2C), color)
    add_text_box(slide, x_off + Inches(0.1), Inches(2.3), Inches(1.9), Inches(0.5), name, font_size=16, color=color, bold=True, alignment=PP_ALIGN.CENTER)
    add_text_box(slide, x_off + Inches(0.1), Inches(2.7), Inches(1.9), Inches(0.7), label, font_size=12, color=LIGHT_GRAY, alignment=PP_ALIGN.CENTER)
    
    if i < 4:
        add_arrow(slide, x_off + Inches(2.1), Inches(2.6), Inches(0.35), Inches(0.2), TEAL, "right")
    x_off += Inches(2.55)

add_text_box(slide, Inches(0.8), Inches(4.2), Inches(11), Inches(0.5), "Confidence Data Formatting Module", font_size=20, color=WHITE, bold=True)

# Diagram of the dedup logic
add_shape_box(slide, Inches(0.8), Inches(4.8), Inches(3.0), Inches(1.5), RGBColor(0x1A, 0x1E, 0x30), GOLD)
add_text_box(slide, Inches(1.0), Inches(5.0), Inches(2.6), Inches(0.4), "Confidence Filter (>= 0.7)", font_size=14, color=GOLD, bold=True)
add_text_box(slide, Inches(1.0), Inches(5.4), Inches(2.6), Inches(0.8), "Drops hallucinations generated by exploratory models.", font_size=12, color=LIGHT_GRAY)

add_arrow(slide, Inches(3.9), Inches(5.4), Inches(0.5), Inches(0.2), GOLD, "right")

add_shape_box(slide, Inches(4.5), Inches(4.8), Inches(3.0), Inches(1.5), RGBColor(0x1A, 0x1E, 0x30), GOLD)
add_text_box(slide, Inches(4.7), Inches(5.0), Inches(2.6), Inches(0.4), "Deduplication via SCSVS", font_size=14, color=GOLD, bold=True)
add_text_box(slide, Inches(4.7), Inches(5.4), Inches(2.6), Inches(0.8), "Merges overlapping vulnerabilities reported cleanly by multiple agents.", font_size=12, color=LIGHT_GRAY)

add_arrow(slide, Inches(7.6), Inches(5.4), Inches(0.5), Inches(0.2), TEAL, "right")

add_shape_box(slide, Inches(8.2), Inches(4.8), Inches(3.5), Inches(1.5), RGBColor(0x15, 0x19, 0x2C), TEAL)
add_text_box(slide, Inches(8.4), Inches(5.0), Inches(3.1), Inches(0.4), "Output Unified Dictionary", font_size=14, color=TEAL, bold=True)
add_text_box(slide, Inches(8.4), Inches(5.4), Inches(3.1), Inches(0.8), "Provides strictly typed JSON to the Patch module for compilation.", font_size=12, color=LIGHT_GRAY)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 5 — TECH STACK
# ═══════════════════════════════════════════════════════════════════════════════
slide = section_title_slide("Technology Stack", "Robust, Maintainable, and Standardized")

slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.3), Inches(11), Inches(0.7),
             "Engineering Stack Map", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(0.95), PURPLE, 2)

categories = [
    ("Core Backend", [
        ("Python 3.12", "Pydantic parsing & asynchronous agent threading."),
        ("FastAPI", "High performance REST microservices logic."),
    ], BLUE),
    ("AI Interfaces", [
        ("Gemini 2.5 Pro", "Vast context window for smart contract compilation."),
        ("Exponential Backoff", "Thread-safe queuing algorithms preventing 429 API blocks."),
    ], PURPLE),
    ("Security Parameters", [
        ("OWASP SCSVS Core", "Maps finding semantics strictly to 231 exact controls."),
        ("CVSS 3.1", "Algorithmic vulnerability severity vector matching."),
    ], TEAL),
    ("Presentation UI", [
        ("Rich Terminal Console", "Color-coded execution streams for CLI audits."),
        ("JSON Dumps", "Strict data structures ready for CI/CD pipeline intake."),
    ], ORANGE),
]

for i, (cat_name, items, color) in enumerate(categories):
    left = Inches(0.4 + i * 3.15)
    top = Inches(1.5)
    add_shape_box(slide, left, top, Inches(2.9), Inches(4.5), RGBColor(0x15, 0x19, 0x2C), color)
    add_text_box(slide, left + Inches(0.15), top + Inches(0.15), Inches(2.6), Inches(0.5),
                 cat_name, font_size=18, color=color, bold=True, alignment=PP_ALIGN.CENTER)

    tf = add_text_box(slide, left + Inches(0.15), top + Inches(1.0), Inches(2.6), Inches(4.0), "", font_size=12).text_frame
    tf.clear()
    for name, desc in items:
        p = tf.add_paragraph()
        p.text = f"{name}\n"
        p.font.bold = True
        p.font.color.rgb = WHITE
        p.font.size = Pt(14)
        run = p.add_run()
        run.text = desc
        run.font.bold = False
        run.font.color.rgb = LIGHT_GRAY
        run.font.size = Pt(12)
        p.space_after = Pt(20)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 6 — FEASIBILITY & ROADMAP
# ═══════════════════════════════════════════════════════════════════════════════
slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.3), Inches(11), Inches(0.7),
             "Feasibility & Scaling Roadmap", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(0.95), GREEN, 2)

phases = [
    ("Current Phase: Live CLI Prototype", [
        "Fully synchronized multi-agent loop executing directly against Solidity nodes.",
        "Deduplication mechanisms and API rate safety completely resolved.",
        "Demonstrated 0 false negatives spanning 6 SWC severity categories.",
        "End-to-End JSON Patch generations via localized .env bindings.",
    ], GREEN, Inches(0.8)),
    ("Future Phase: Distributed Production Pipeline", [
        "Vector integration with ChromaDB / PostgreSQL for cross-contract intelligence.",
        "Integration of Foundry/Anvil natively into Exploit Agent for simulated sandboxing.",
        "Celery scheduling combined with Redis for parallel multi-file dependency parsing.",
        "GitHub Actions / WebHooks implementing auditing hooks on direct pull-requests.",
    ], CYAN, Inches(6.8)),
]

for title, items, color, left in phases:
    add_text_box(slide, left, Inches(1.5), Inches(5.5), Inches(0.5), title, font_size=20, color=color, bold=True)
    add_shape_box(slide, left, Inches(2.1), Inches(5.6), Inches(4.5), RGBColor(0x15, 0x19, 0x2C), color)
    
    tf = add_text_box(slide, left + Inches(0.2), Inches(2.4), Inches(5.2), Inches(4.0), "", font_size=15).text_frame
    tf.clear()
    for item in items:
        p = add_para(tf, f" {item}", font_size=16, color=LIGHT_GRAY, bullet=True)
        p.space_after = Pt(20)

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 7 — COMPETITIVE ANALYSIS
# ═══════════════════════════════════════════════════════════════════════════════
slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.3), Inches(11), Inches(0.7),
             "Competitive Tooling Comparison", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(0.95), ORANGE, 2)

tools = [
    ("Slither Engine", "Static Parsing", "Zero cognitive analysis. Fails entirely on governance attacks or Oracle manipulation logic.", RED),
    ("Mythril Suite", "Symbolic Maths", "Heavy O(N) path expansion. Often times out on major multi-inheritance contracts. High resource drain.", RED),
    ("GPT-4 Chatbots", "NLP Prompting", "High risk of prompt drift. Outputs unstable formatted data. No CVSS / SWC standardized severity mappings.", ORANGE),
    ("Agentic Pipeline (Ours)", "Machine Matrix", "Synchronizes AST structural static detection directly alongside vast semantic economic logic capabilities.", GREEN),
]

y_start = Inches(1.6)
for i, (tool, approach, gaps, color) in enumerate(tools):
    bg = RGBColor(0x15, 0x19, 0x2C) if i % 2 == 0 else RGBColor(0x1A, 0x1E, 0x30)
    add_shape_box(slide, Inches(0.8), y_start + i * Inches(1.2), Inches(11.7), Inches(1.1), bg, color)
    add_text_box(slide, Inches(1.0), y_start + i * Inches(1.2) + Inches(0.2), Inches(3.0), Inches(0.6), tool, font_size=18, color=color, bold=True)
    add_text_box(slide, Inches(4.0), y_start + i * Inches(1.2) + Inches(0.3), Inches(2.2), Inches(0.6), approach, font_size=14, color=LIGHT_GRAY, bold=True)
    
    tf = add_text_box(slide, Inches(6.3), y_start + i * Inches(1.2) + Inches(0.25), Inches(5.8), Inches(0.6), "", font_size=14).text_frame
    tf.clear()
    p = tf.add_paragraph()
    p.text = gaps
    p.font.size = Pt(14)
    p.font.color.rgb = WHITE if color == GREEN else LIGHT_GRAY
    p.alignment = PP_ALIGN.LEFT

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 8 — EXTENDED REFERENCES (SLIDE 16 FIX)
# ═══════════════════════════════════════════════════════════════════════════════
slide = section_title_slide("References", "Standards, Repositories & Academic Frameworks")

slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, DARK_BG)
add_text_box(slide, Inches(0.8), Inches(0.3), Inches(11), Inches(0.7),
             "Technical References & Open Source Libraries", font_size=30, color=WHITE, bold=True)
add_accent_line(slide, Inches(0.95), CYAN, 2)

refs = [
    ("OWASP SCSVS Specification:", "The Smart Contract Security Verification Standard used for categorizing identified flaws. (https://scs.owasp.org/SCSVS)"),
    ("GenSecAI-Ops Whitepaper:", "Academic conference document outlining the Agentic Security Operations model initially presented at SEDE 2025."),
    ("SWC Registry:", "Smart Contract Weakness Classification standard mapping code vulnerabilities to execution faults. (https://swcregistry.io)"),
    ("CVSS v3.1 Specifications:", "Common Vulnerability Scoring System managed by FIRST.org; used for standardized severity mathematical outputs."),
    ("DeFiHackLabs Core:", "Extensive open-source curated JSON list of real-world decentralized finance contract attacks. (https://github.com/SunWeb3Sec)"),
    ("Google DeepMind Gemini API:", "Documentation surrounding REST implementation parameters for context token reasoning. (https://ai.google.dev/docs)"),
    ("OpenZeppelin Documentation:", "Standardized Ethereum smart contract security mitigation modules utilized as semantic templates. (https://docs.openzeppelin.com/)")
]

tf = add_text_box(slide, Inches(1.0), Inches(1.5), Inches(11.0), Inches(5.5), "", font_size=14).text_frame
tf.clear()
for title, text in refs:
    p = tf.add_paragraph()
    p.text = f"{title}  "
    p.font.bold = True
    p.font.color.rgb = CYAN
    p.font.size = Pt(16)
    p.level = 0
    p.space_after = Pt(15)
    
    run = p.add_run()
    run.text = text
    run.font.bold = False
    run.font.size = Pt(14)
    run.font.color.rgb = LIGHT_GRAY

# ═══════════════════════════════════════════════════════════════════════════════
# SLIDE 9 — THANK YOU
# ═══════════════════════════════════════════════════════════════════════════════
slide = prs.slides.add_slide(prs.slide_layouts[6])
set_slide_bg(slide, NAVY)

# Technical conclusion grid
for i in range(14):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(i), Inches(0), Pt(1), Inches(7.5))
    shape.fill.solid()
    shape.fill.fore_color.rgb = RGBColor(0x15, 0x19, 0x2C)
    shape.line.fill.background()
for i in range(8):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(i), Inches(13.3), Pt(1))
    shape.fill.solid()
    shape.fill.fore_color.rgb = RGBColor(0x15, 0x19, 0x2C)
    shape.line.fill.background()

add_text_box(slide, Inches(0.8), Inches(2.0), Inches(11), Inches(1.2), "Thank You", font_size=56, color=WHITE, bold=True, alignment=PP_ALIGN.CENTER)
add_accent_line(slide, Inches(3.3), TEAL, 3)
add_text_box(slide, Inches(0.8), Inches(3.6), Inches(11), Inches(0.7), "Smart Contract Agentic Auditor Architecture", font_size=24, color=TEAL, alignment=PP_ALIGN.CENTER)
add_text_box(slide, Inches(0.8), Inches(4.5), Inches(11), Inches(0.7), "Questions or Repository Details?", font_size=20, color=LIGHT_GRAY, alignment=PP_ALIGN.CENTER)

# ═══════════════════════════════════════════════════════════════════════════════
# SAVE
# ═══════════════════════════════════════════════════════════════════════════════
prs.save(OUTPUT_PATH)
print(f"\n[OK] Technical Flowchart Presentation saved to: {OUTPUT_PATH}")
print(f"  Total slides: {len(prs.slides)}")
