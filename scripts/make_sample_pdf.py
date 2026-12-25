"""Generate a 3-page PDF matching the attached Campus Innovation Centre sample guide.

Uses only the Python standard library so no extra dependencies are needed.
The generated file is explicitly named *_regenerated.pdf so it is never confused
with an original uploaded binary.
"""

from __future__ import annotations

from pathlib import Path

PAGES: list[tuple[str, list[str]]] = [
    (
        "Campus Innovation Centre - Sample Guide",
        [
            "The centre opens Monday to Friday, from 9:00 AM to 5:00 PM. It is closed on Sundays and public",
            "holidays.",
            "",
            "Students can reserve a project room for up to two hours per day. Reservations must be made at",
            "least 24 hours in advance.",
            "",
            "The centre is located on the second floor of the main academic building.",
        ],
    ),
    (
        "Equipment and Reservations",
        [
            "The centre has six desktop computers, two 3D printers and four project rooms.",
            "",
            "Students must return borrowed equipment within three working days. A student ID is required for",
            "borrowing.",
            "",
            "Each 3D printing request may use up to 100 grams of material. Requests are reviewed within two",
            "working days.",
        ],
    ),
    (
        "Events and Contacts",
        [
            "The monthly project showcase takes place on the last Friday of each month at 2:00 PM.",
            "",
            "Teams must register for the showcase at least five days before the event.",
            "",
            "For general enquiries, contact the centre's front desk during opening hours. This guide is fictional",
            "and intended for testing document question answering.",
        ],
    ),
]


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_content_stream(title: str, lines: list[str]) -> bytes:
    cmds: list[str] = [
        "BT",
        "/F2 18 Tf",
        "72 720 Td",
        f"({_pdf_escape(title)}) Tj",
        "/F1 11 Tf",
        "0 -36 Td",
    ]
    for line in lines:
        if line:
            cmds.append(f"({_pdf_escape(line)}) Tj")
        cmds.append("0 -18 Td")
    cmds.append("ET")
    return "\n".join(cmds).encode("ascii")


def build_pdf(pages: list[tuple[str, list[str]]]) -> bytes:
    """Assemble a minimal valid PDF 1.4 document with Helvetica/Helvetica-Bold fonts."""
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    font_reg_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_ids: list[int] = []
    for title, lines in pages:
        stream = _build_content_stream(title, lines)
        content_body = (
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream"
        )
        content_id = add_obj(content_body)
        page_body = (
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        ).encode("ascii")
        page_ids.append(add_obj(page_body))

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    objects[pages_id - 1] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    out_path = root / "samples" / "campus_innovation_centre_sample_regenerated.pdf"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(build_pdf(PAGES))
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes, {len(PAGES)} pages)")


if __name__ == "__main__":
    main()
