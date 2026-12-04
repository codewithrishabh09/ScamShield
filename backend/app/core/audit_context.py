from fastapi import Request


def get_request_metadata(
    request: Request,
) -> tuple[str | None, str | None]:
    client_ip = None

    if request.client:
        client_ip = request.client.host

    user_agent = request.headers.get("user-agent")

    return client_ip, user_agent