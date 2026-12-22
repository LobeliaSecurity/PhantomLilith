import typing


class DefineMapping(typing.TypedDict):
    string_key: str
    int_value: int


class DefineUtilClass:
    def __init__(self, define_mapping: dict) -> None:
        self.__strMap__ = {}
        for key, value in define_mapping.items():
            self.__define__(key, value)

    def __define__(self, define_key: str, define_value: int) -> None:
        setattr(self, define_key, define_value)
        self.__strMap__[define_value] = define_key

    def getStr(self, key: int) -> str | None:
        return self.__strMap__.get(key)

    def __repr__(self) -> str:
        return f"DefineUtilClass({len(self.__strMap__)} values)"
