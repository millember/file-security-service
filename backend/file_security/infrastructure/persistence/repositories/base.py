from sqlalchemy.orm import Session


class SqlRepositoryBase:
    def __init__(self, session: Session) -> None:
        self._session = session
