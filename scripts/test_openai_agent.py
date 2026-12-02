"""Проверка OPENAI_API_KEY и запуска минимального AegisChain-агента."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from openai import AuthenticationError, OpenAI, PermissionDeniedError, RateLimitError


ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def main() -> int:
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    model = os.getenv("OPENAI_AGENT_MODEL", "gpt-6-astra").strip() or "gpt-6-astra"

    if not api_key:
        print("OPENAI_API_KEY не найден. Добавьте его в локальный файл .env.")
        return 2

    session_id: str | None = None
    try:
        with OpenAI(api_key=api_key) as client:
            with client.beta.agents.sessions.create(
                agent={
                    "name": "AegisChain Bootstrap Agent",
                    "model": model,
                    "instructions": (
                        "You are the bootstrap agent for AegisChain. "
                        "For this connection test, follow the user's output instruction exactly."
                    ),
                },
                environment={"type": "openai_hosted"},
                input="Reply exactly: AegisChain agent connection OK",
                stream=True,
            ).with_result_collection() as stream:
                for _event in stream:
                    pass
                result = stream.get_final_result()

            session_id = result.session_id
            print(result.output_text)
            print(f"Session: {session_id}")

            deleted = client.beta.agents.sessions.delete(session_id)
            print(f"Cleanup: deleted={deleted.deleted}")
        return 0
    except AuthenticationError:
        print("Ключ отклонён OpenAI. Проверьте OPENAI_API_KEY в локальном .env.")
    except PermissionDeniedError:
        print(
            "Ключ работает, но ему не хватает прав Agents API: "
            "api.agents.read, api.agents.write и api.responses.write."
        )
    except RateLimitError:
        print("Лимит или баланс API не позволяет выполнить тестовый запрос.")
    except Exception as exc:
        print(f"Тест агента завершился ошибкой: {type(exc).__name__}: {exc}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
