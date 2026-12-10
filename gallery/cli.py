import argparse
import getpass
import warnings
from datetime import date, datetime, time, timezone
from pathlib import Path

import httpx

from .signing import request_signature
from .storage import MAX_IMAGE_SIZE, image_mime


SERVER = "http://127.0.0.1:8000"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
NETWORK_TIMEOUT = 30.0
PAGE_SIZE = 20
SUFFIX = {"image/png": ".png", "image/jpeg": ".jpg"}
ACTIONS = {
    "register": "Регистрация",
    "login": "Вход",
    "logout": "Выход",
    "change_password": "Смена пароля",
    "list_images": "Список изображений",
    "upload_image": "Загрузка изображения",
    "view_image": "Скачивание изображения",
    "edit_image": "Правка изображения",
    "delete_image": "Удаление изображения",
    "view_history": "Просмотр истории",
    "delete_history": "Очистка истории",
}
RESULTS = {"success": "Успешно", "rejected": "Отклонено"}


class MenuError(Exception):
    pass


def read_text(prompt, read=None):
    if read is None:
        read = input
    while True:
        try:
            value = read(prompt)
            value.encode("utf-8")
            return value
        except UnicodeError:
            print("Введите строку заново. Терминал ожидает UTF-8.")


def choose(options, prompt="Выберите номер > ", default=None):
    for number, name in options.items():
        print(f"{number}. {name}")
    while True:
        number = read_text(prompt).strip()
        if not number and default is not None:
            return default
        if number in options:
            return number
        print("Введите номер из меню.")


def filter_option(values, prompt):
    keys = list(values)
    options = {}
    for number, key in enumerate(keys, 1):
        options[str(number)] = values[key]
    selection = choose(options, prompt, default="")
    if not selection:
        return None
    return keys[int(selection) - 1]


def read_date(prompt):
    while True:
        text = read_text(prompt).strip()
        if not text:
            return None
        try:
            value = date.fromisoformat(text)
            if value.isoformat() == text:
                return value
        except ValueError:
            pass
        print("Введите дату в формате ГГГГ-ММ-ДД или нажмите Enter.")


def date_cutoff(day):
    return datetime.combine(day, time.min, timezone.utc)


def password(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return read_text(prompt, getpass.getpass)
        except getpass.GetPassWarning:
            raise MenuError("Откройте терминал, в котором можно скрыть ввод пароля.") from None


def new_password():
    first = password("Пароль > ")
    if first != password("Повторите пароль > "):
        raise MenuError("Пароли не совпадают.")
    return first


def image_id():
    while True:
        value = read_text("ID изображения (Enter — отмена) > ").strip()
        if not value:
            return None
        if value.isascii() and value.isdecimal() and len(value) <= 19:
            number = int(value)
            if 1 <= number <= 2**63 - 1:
                return number
        print("Введите положительный ID изображения.")


def approved(prompt):
    value = read_text(prompt).strip().lower()
    return value in {"да", "д"}


def visible(text):
    characters = []
    for character in str(text):
        if character.isprintable():
            characters.append(character)
        else:
            characters.append(" ")
    return "".join(characters)


def response_data(response):
    try:
        data = response.json()
    except ValueError:
        raise MenuError("Сервер вернул неожиданный ответ.") from None
    if not isinstance(data, dict):
        raise MenuError("Сервер вернул неожиданный ответ.")
    return data


class GalleryCLI:
    def __init__(self, client):
        self.client = client
        self.user_id = None
        self.token = None

    def forget_session(self):
        self.user_id = None
        self.token = None

    def request(self, method, path, protected=True, **options):
        request = self.client.build_request(method, "/api/v1" + path, **options)
        if protected:
            if self.token is None:
                raise MenuError("Сначала войдите в аккаунт.")
            body = request.read()
            signature = request_signature(
                request.method, request.url.path, request.url.query, body, self.token
            )
            request.headers["Authorization"] = signature.hex()
            request.headers["X-User-Id"] = str(self.user_id)

        try:
            response = self.client.send(request, follow_redirects=False)
        except httpx.TimeoutException:
            raise MenuError("Сервер не ответил за 30 секунд. Повторите запрос.") from None
        except httpx.RequestError:
            raise MenuError("Сервер недоступен. Проверьте запуск и адрес в --server.") from None

        if response.is_success:
            return response
        if protected and response.status_code == 401:
            self.forget_session()
            raise MenuError("Сессия завершена. Войдите снова.")
        if response.status_code < 500:
            detail = response_data(response).get("detail")
            if isinstance(detail, str):
                raise MenuError(visible(detail))
        raise MenuError(f"Сервер не выполнил запрос (HTTP {response.status_code}).")

    def run(self):
        guest = {
            "1": ("Войти", self.login),
            "2": ("Зарегистрироваться", self.register),
        }
        account = {
            "1": ("Список и поиск изображений", self.list_images),
            "2": ("Скачать изображение", self.download_image),
            "3": ("Посмотреть историю", self.view_history),
            "4": ("Очистить историю", self.clear_history),
            "5": ("Сменить пароль", self.change_password),
            "6": ("Выйти из аккаунта", self.logout),
            "7": ("Загрузить изображение", self.upload_image),
            "8": ("Изменить название или описание", self.edit_image),
            "9": ("Удалить изображение", self.delete_image),
        }
        try:
            while True:
                print("\nГалерея")
                actions = account if self.token else guest
                options = {}
                for number, item in actions.items():
                    options[number] = item[0]
                options["0"] = "Закрыть программу"
                chosen = choose(options)
                if chosen == "0":
                    break
                action = actions[chosen][1]
                try:
                    action()
                except MenuError as error:
                    print(error)
        except (KeyboardInterrupt, EOFError):
            print()
        finally:
            if self.token is not None:
                try:
                    self.logout()
                except MenuError as error:
                    print(error)
                    self.forget_session()
        print("Работа завершена.")

    def register(self):
        name = read_text("Имя пользователя > ").strip()
        data = {"username": name, "password": new_password()}
        self.request("POST", "/auth/register", protected=False, json=data)
        print("Аккаунт создан. Теперь можно войти.")

    def login(self):
        name = read_text("Имя пользователя > ").strip()
        data = {"username": name, "password": password("Пароль > ")}
        response = self.request("POST", "/auth/login", protected=False, json=data)
        session = response_data(response)
        self.user_id = session["userId"]
        self.token = session["token"]
        print("Вход выполнен.")

    def logout(self):
        self.request("POST", "/auth/logout")
        self.forget_session()
        print("Вы вышли из аккаунта.")

    def change_password(self):
        current = password("Текущий пароль > ")
        data = {"current_password": current, "new_password": new_password()}
        self.request("PATCH", "/users/me/password", json=data)
        print("Пароль изменён.")

    def list_images(self):
        search = read_text("Поиск по названию (Enter — все) > ").strip()
        first = read_date("С даты ГГГГ-ММ-ДД (Enter — без ограничения) > ")
        last = read_date("По дату ГГГГ-ММ-ДД (Enter — без ограничения) > ")
        if first and last and first > last:
            raise MenuError("Начальная дата должна быть раньше конечной.")
        sorting = choose({"1": "По дате", "2": "По названию"}, default="1")
        direction = choose({"1": "По убыванию", "2": "По возрастанию"}, default="1")
        params = {
            "sort": "created_at" if sorting == "1" else "title",
            "order": "desc" if direction == "1" else "asc",
        }
        if search:
            params["search"] = search
        if first:
            params["date_from"] = first.isoformat()
        if last:
            params["date_to"] = last.isoformat()
        self.pages("/images", params, self.print_image, "Изображений нет.")

    def print_image(self, image):
        title = visible(image["title"])
        name = visible(image["original_name"])
        stamp = image["created_at"][:10]
        print(f"#{image['id']}  {title}  |  {name}  |  {stamp} UTC")
        if image["description"]:
            print("   " + visible(image["description"]))

    def download_image(self):
        number = image_id()
        if number is None:
            return
        response = self.request("GET", f"/images/{number}")
        suffix = SUFFIX.get(response.headers.get("content-type"))
        if suffix is None:
            raise MenuError("Сервер вернул неожиданный тип файла.")
        default = f"image_{number}{suffix}"
        destination = read_text(f"Сохранить как (Enter — {default}) > ").strip()
        path = Path(destination or default).expanduser()
        created = False
        try:
            with path.open("xb") as file:
                created = True
                file.write(response.content)
        except FileExistsError:
            raise MenuError("Файл с таким именем уже существует.") from None
        except OSError:
            if created:
                try:
                    path.unlink()
                except OSError:
                    pass
            raise MenuError("Не удалось сохранить файл. Проверьте путь и права записи.") from None
        print(f"Файл сохранён: {visible(path)}")

    def upload_image(self):
        filename = read_text("Путь к JPEG или PNG (Enter — отмена) > ").strip()
        if not filename:
            return
        path = Path(filename).expanduser()
        mime_type = image_mime(path.name)
        if mime_type is None:
            raise MenuError("Выберите файл JPEG или PNG.")
        try:
            with path.open("rb") as file:
                contents = file.read(MAX_IMAGE_SIZE + 1)
        except OSError:
            raise MenuError("Не удалось прочитать файл. Проверьте путь.") from None
        if len(contents) > MAX_IMAGE_SIZE:
            raise MenuError("Размер изображения превышает 10 МиБ.")
        title = read_text("Название > ").strip()
        if not title:
            raise MenuError("Укажите название изображения.")
        description = read_text("Описание (Enter — пустое) > ")
        data = {"title": title, "description": description}
        files = {"file": (path.name, contents, mime_type)}
        response = self.request("POST", "/images", data=data, files=files)
        print(f"Изображение загружено. ID {response_data(response)['id']}.")

    def edit_image(self):
        number = image_id()
        if number is None:
            return
        data = {}
        title = read_text("Новое название (Enter — оставить прежнее) > ").strip()
        if title:
            data["title"] = title
        change = choose({"1": "Ввести описание", "2": "Очистить описание",
                         "0": "Оставить описание"}, default="0")
        if change == "1":
            data["description"] = read_text("Новое описание > ")
        elif change == "2":
            data["description"] = ""
        if not data:
            print("Правка отменена.")
            return
        response = self.request("PATCH", f"/images/{number}", json=data)
        print("Метаданные изменены.")
        self.print_image(response_data(response))

    def delete_image(self):
        number = image_id()
        if number is None:
            return
        if not approved(f"Удалить изображение #{number}? (да/нет) > "):
            print("Удаление отменено.")
            return
        self.request("DELETE", f"/images/{number}")
        print("Изображение удалено.")

    def view_history(self):
        action = filter_option(ACTIONS, "Действие (Enter — все) > ")
        result = filter_option(RESULTS, "Результат (Enter — все) > ")
        day = read_date("До даты ГГГГ-ММ-ДД (Enter — без ограничения) > ")
        cutoff = datetime.now(timezone.utc)
        if day:
            cutoff = min(cutoff, date_cutoff(day))
        params = {"before": cutoff.isoformat()}
        if action:
            params["action"] = action
        if result:
            params["result"] = result
        self.pages("/history", params, self.print_history, "Записей истории нет.")

    def print_history(self, item):
        stamp = item["created_at"][:19].replace("T", " ")
        action = ACTIONS.get(item["action"], item["action"])
        result = RESULTS.get(item["result"], item["result"])
        details = f"{stamp} UTC  |  {action}  |  {result}"
        if item["object_id"] is not None:
            details += f"  |  объект #{item['object_id']}"
        print(visible(details))

    def clear_history(self):
        day = read_date("До даты ГГГГ-ММ-ДД (Enter — вся история) > ")
        params = {}
        if day:
            params["before"] = date_cutoff(day).isoformat()
            print(f"Будут удалены записи до начала {day} по UTC.")
        else:
            print("Будут удалены все записи вашей истории.")
        if not approved("Очистить историю? (да/нет) > "):
            print("Очистка отменена.")
            return
        response = self.request("DELETE", "/history", params=params)
        print(f"Удалено записей: {response_data(response)['deleted']}.")

    def pages(self, path, params, print_item, empty_message):
        page = 1
        params = dict(params)
        params["page_size"] = PAGE_SIZE
        while True:
            params["page"] = page
            data = response_data(self.request("GET", path, params=params))
            if not data["items"]:
                print(empty_message)
                return
            pages = (data["total"] + PAGE_SIZE - 1) // PAGE_SIZE
            print(f"Страница {page} из {pages}. Всего записей: {data['total']}.")
            for item in data["items"]:
                print_item(item)
            if pages == 1:
                return
            options = {}
            if page < pages:
                options["1"] = "Следующая страница"
            if page > 1:
                options["2"] = "Предыдущая страница"
            options["0"] = "Вернуться в меню"
            choice = choose(options)
            if choice == "0":
                return
            if choice == "1":
                page += 1
            else:
                page -= 1


def server_url(value):
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL:
        raise argparse.ArgumentTypeError("Укажите адрес сервера.") from None
    if not url.host or url.userinfo or url.query or url.fragment:
        raise argparse.ArgumentTypeError("Укажите адрес сервера в формате URL.")
    if url.scheme == "https" or (url.scheme == "http" and url.host in LOCAL_HOSTS):
        return url
    raise argparse.ArgumentTypeError("Для удалённого сервера укажите адрес с HTTPS.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Терминальный клиент «Галерея».")
    parser.add_argument("--server", default=SERVER, type=server_url, metavar="URL",
                        help=f"адрес сервера (по умолчанию {SERVER})")
    arguments = parser.parse_args(argv)
    use_proxy = arguments.server.host not in LOCAL_HOSTS
    with httpx.Client(base_url=arguments.server, timeout=NETWORK_TIMEOUT, trust_env=use_proxy) as client:
        menu = GalleryCLI(client)
        menu.run()


if __name__ == "__main__":
    main()
