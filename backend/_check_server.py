import asyncio
import logging
import sys
import traceback

logging.basicConfig(level=logging.INFO, stream=sys.stdout)

from app.main import lifespan, app
from app.config import get_settings


async def main():
    try:
        async with lifespan(app):
            print("LIFESPAN OK")
    except Exception as e:
        print("LIFESPAN FAILED:")
        traceback.print_exc()


if __name__ == "__main__":
    asyncio.run(main())
