from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"


class PageStructureError(ValueError):
    pass


def _text(card: Tag, selector: str) -> str:
    element = card.select_one(selector)
    return "" if element is None else element.get_text(" ", strip=True)


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )

    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records = []
    for card_index, card in enumerate(cards, start=1):
        time_element = card.select_one("time")
        observed_at = ""
        if time_element is not None:
            observed_at = str(time_element.get("datetime", ""))
        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": str(card.get("data-id", "")),
                "observed_at": observed_at,
                "group": _text(card, ".group"),
                "x": _text(card, ".x"),
                "y": _text(card, ".y"),
            }
        )
    return records
