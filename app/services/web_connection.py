import http.client
import socket
import ssl
import certifi




def tls_context() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=certifi.where())


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS-соединение с подключением к заранее проверенному IP."""

    def __init__(
        self,
        domain: str,
        resolved_ip: str,
        timeout: float = 10,
    ):
        super().__init__(
            host=domain,
            port=443,
            timeout=timeout,
            context=tls_context(),
        )
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise
