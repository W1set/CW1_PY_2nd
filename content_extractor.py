"""Find email addresses and image requests inside the packet payloads.

This module covers task 3 of the coursework:
    a) email addresses in To: fields
    b) email addresses in From: fields
    c) full URLs of requests for image files
    d) the file names of those images

Regular expressions were tested on https://pythex.org/
The email pattern is a simplified one and does not cover every address
allowed by RFC 5322, but it works for normal addresses.
"""

import os.path
import re
from urllib.parse import urlparse, urlunparse

import dpkt  # type: ignore[import-untyped]

from pcap_reader import PacketInfo

# A header line such as "To: Bob <bob@example.com>". The ^ together with
# re.MULTILINE means the line must start with To/From, so headers like
# "Reply-To:" are not matched by accident.
HEADER_PATTERN = re.compile(r"^(To|From):(.*)$",
                            re.IGNORECASE | re.MULTILINE)
EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Only the start of an HTTP request is checked here, dpkt does the rest
HTTP_REQUEST_PATTERN = re.compile(rb"^(GET|POST|HEAD|PUT) ")
IMAGE_PATTERN = re.compile(r"\.(jpg|jpeg|gif|png)$", re.IGNORECASE)


def find_emails(packets: list[PacketInfo]) -> tuple[set[str], set[str]]:
    """Return two sets of unique email addresses: (to_emails, from_emails)."""
    to_emails: set[str] = set()
    from_emails: set[str] = set()
    for packet in packets:
        if not packet.payload:
            continue
        # errors="ignore" because some payloads are binary data
        text = packet.payload.decode("utf-8", errors="ignore")
        for field, value in HEADER_PATTERN.findall(text):
            for email in EMAIL_PATTERN.findall(value):
                # the domain part is not case sensitive, so lower case
                # stops the same address being listed twice
                if field.lower() == "to":
                    to_emails.add(email.lower())
                else:
                    from_emails.add(email.lower())
    return to_emails, from_emails


def get_request_url(payload: bytes) -> str | None:
    """Build the full URL of an HTTP request, or return None.

    The Host header and the URI are taken from the request with dpkt.
    """
    if not HTTP_REQUEST_PATTERN.match(payload):
        return None
    try:
        request = dpkt.http.Request(payload)
    except dpkt.UnpackError:
        # the request is split over more than one packet or is broken
        return None

    uri = request.uri
    # A request sent to a proxy already contains the whole URL
    if urlparse(uri).scheme in ("http", "https"):
        return str(uri)

    host = request.headers.get("host", "")
    path, _, query = uri.partition("?")
    # Plain HTTP requests can be read in the capture, HTTPS can not,
    # so the scheme here is http.
    return urlunparse(("http", host, path, "", query, ""))


def find_image_urls(packets: list[PacketInfo]) -> list[str]:
    """Return a sorted list of unique URLs that request image files."""
    image_urls: set[str] = set()
    for packet in packets:
        url = get_request_url(packet.payload)
        if url is None:
            continue
        # only check the path, so "?size=big" at the end does not matter
        if IMAGE_PATTERN.search(urlparse(url).path):
            image_urls.add(url)
    return sorted(image_urls)


def get_filenames(urls: list[str]) -> list[str]:
    """Return a sorted list of unique file names from a list of URLs."""
    filenames: set[str] = set()
    for url in urls:
        path = urlparse(url).path
        filenames.add(os.path.basename(path))
    return sorted(filenames)


def print_list(title: str, items: list[str]) -> None:
    """Print a title and a numbered list, or a message if it is empty."""
    print(f"\n{title} ({len(items)} found):")
    if not items:
        print("    none")
    for number, item in enumerate(items, start=1):
        print(f"    {number:>3}. {item}")


def print_extracted_data(to_emails: set[str], from_emails: set[str],
                         urls: list[str], filenames: list[str]) -> None:
    """Print all results of task 3 in separate sections."""
    print("\n=== Task 3: Emails and image requests ===")
    print_list("Email addresses in To: fields", sorted(to_emails))
    print_list("Email addresses in From: fields", sorted(from_emails))
    print_list("Full URLs of requested images", urls)
    print_list("Image file names", filenames)
