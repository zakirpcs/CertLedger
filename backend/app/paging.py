"""Splitting long lists into pages (the page links come from templates/partials/pager.html)."""


def clamp(page: int, total: int, per_page: int) -> tuple[int, int]:
    """(the page to show, the number of pages): out-of-range page numbers go to the nearest page."""
    total_pages = max(1, -(-total // per_page))
    return min(max(page, 1), total_pages), total_pages


def page_links(page: int, total_pages: int) -> list:
    """Page numbers to link: all of them up to 7, else first, last and the neighbours of this one (None = …)."""
    if total_pages <= 7:
        return list(range(1, total_pages + 1))
    pages: list = [1]
    w_start = max(2, page - 1)
    w_end = min(total_pages - 1, page + 1)
    if w_start > 2:
        pages.append(None)
    pages.extend(range(w_start, w_end + 1))
    if w_end < total_pages - 1:
        pages.append(None)
    pages.append(total_pages)
    return pages
