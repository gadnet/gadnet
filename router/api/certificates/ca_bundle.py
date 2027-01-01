from __future__ import annotations

from pathlib import Path

from ..core.config import get_config
from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)


def ensure_ca_bundle_sync() -> bool:
    from ..infrastructure.system.privileged import (
        PrivilegedOperationError,
        priv_write,
    )

    try:
        security = get_config().security
        ca_dir = Path(security.CA_DIR)
        bundle_path = Path(security.CA_BUNDLE_PATH)
        root_ca = ca_dir / "root_ca.crt"
        intermediate_ca = ca_dir / "intermediate_ca.crt"

        if not root_ca.exists() or not intermediate_ca.exists():
            logger.debug("CA certificates not found - skipping bundle creation")
            return False

        root_content = root_ca.read_text()
        intermediate_content = intermediate_ca.read_text()
        bundle_content = f"{root_content}\n{intermediate_content}"

        try:
            priv_write(bundle_path, bundle_content, mode="644", owner="root:gadnet")
            logger.info(f"CA bundle created: {bundle_path}")
            return True
        except PrivilegedOperationError as e:
            logger.warning(f"Failed to create CA bundle via gadnet-priv: {e}")
            bundle_path.write_text(bundle_content)
            logger.info(f"CA bundle created (direct write): {bundle_path}")
            return True

    except Exception as e:
        logger.warning(f"Failed to create CA bundle: {e}")
        return False
