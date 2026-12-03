from impacket.smbconnection import SMBConnection

from lsassy.logger import lsassy_logger
from lsassy.retry import ErrorType, Failure


class Session:
    """
    Custom impacket SMB session
    """

    def __init__(self, smb_session=None):
        self.smb_session = smb_session
        self.last_failure = None
        self.address = ""
        self.target_ip = ""
        self.port = 445
        self.username = ""
        self.password = ""
        self.lmhash = ""
        self.nthash = ""
        self.domain = ""
        self.aesKey = ""
        self.dc_ip = ""
        self.kerberos = False
        self.timeout = 5

    def get_session(
        self,
        address,
        target_ip="",
        port=445,
        username="",
        password="",
        lmhash="",
        nthash="",
        domain="",
        aesKey="",
        dc_ip="",
        kerberos=False,
        timeout=5,
    ):
        """
        Login on remote host
        :param address: Remote host
        :param target_ip: Remote host IP address
        :param port: Remote port
        :param username: Username
        :param password: Password
        :param lmhash: LM Hash
        :param nthash: NT Hash
        :param domain: Domain
        :param aesKey: AES Key
        :param dc_ip: Domain Controller IP address
        :param kerberos: Use kerberos
        :return: SMB Session
        """
        self.last_failure = None

        try:
            self.smb_session = SMBConnection(
                address, target_ip, None, sess_port=port, timeout=timeout
            )
        except Exception as e:
            lsassy_logger.warning("Network error", exc_info=True)
            self.last_failure = Failure.from_exception(
                "connect",
                e,
                reason="network error while opening SMB connection: {}".format(e),
                default=ErrorType.RETRYABLE,
            )
            self.smb_session = None
            return None
        lsassy_logger.debug(f"smb_session: {self.smb_session}")

        try:
            if kerberos is True:
                self.smb_session.kerberosLogin(
                    username, password, domain, lmhash, nthash, aesKey, dc_ip
                )
            else:
                self.smb_session.login(username, password, domain, lmhash, nthash)
            lsassy_logger.info("SMB session opened")
        except Exception as e:
            if "KDC_ERR_S_PRINCIPAL_UNKNOWN" in str(e):
                lsassy_logger.error(
                    "Connection error (Use FQDN for kerberos authentication)",
                    exc_info=True,
                )
            else:
                lsassy_logger.error("Connection error", exc_info=True)
            self.last_failure = Failure.from_exception(
                "authentication",
                e,
                reason="authentication failed: {}".format(e),
                default=ErrorType.NON_RETRYABLE,
            )
            self.smb_session = None
            return None

        try:
            lsassy_logger.debug("Connecting to C$")
            self.smb_session.connectTree("C$")
        except Exception as e:
            if username:
                lsassy_logger.error(
                    "User '{}' can not access admin shares on {}".format(
                        username, address
                    )
                )
                reason = "user '{}' can not access admin shares on {}".format(
                    username, address
                )
            else:
                lsassy_logger.error("Can not access admin shares on {}".format(address))
                reason = "can not access admin shares on {}".format(address)
            self.last_failure = Failure.from_exception(
                "admin_share",
                e,
                reason="{}: {}".format(reason, e),
                default=ErrorType.NON_RETRYABLE,
            )
            self.smb_session = None
            return None

        self.address = address
        self.target_ip = target_ip
        self.port = port
        self.username = username
        self.password = password
        self.lmhash = lmhash
        self.nthash = nthash
        self.domain = domain
        self.aesKey = aesKey
        self.dc_ip = dc_ip
        self.kerberos = kerberos
        self.timeout = timeout
        self.last_failure = None

        lsassy_logger.info("Authentication successful")
        return True

    def login(self):
        return self.get_session(
            self.address,
            self.target_ip,
            self.port,
            self.username,
            self.password,
            self.lmhash,
            self.nthash,
            self.domain,
            self.aesKey,
            self.dc_ip,
            self.kerberos,
            self.timeout,
        )
