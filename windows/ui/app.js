(function () {
  'use strict';
  var V = { S: null, MESH: null, RU: null, UPD: null, ROUTES: null, SET: null, SEC: null, TG: null, EXP: null };
  var CFG = { tab: 'dashboard', ruFailOnly: false };
  var LS = { theme: 'aurora_theme', sec: 'aurora_sec_tok', tfa: 'aurora_2fa', lang: 'aurora_lang' };

  /* ================= I18N ================= */
  var LANGS = [
    { c: 'ru', n: 'Русский' }, { c: 'en', n: 'English' }, { c: 'es', n: 'Español' },
    { c: 'de', n: 'Deutsch' }, { c: 'fr', n: 'Français' }, { c: 'tr', n: 'Türkçe' },
    { c: 'pt', n: 'Português' }, { c: 'zh', n: '中文' }, { c: 'ar', n: 'العربية' }, { c: 'hi', n: 'हिन्दी' }
  ];
  var I18N = {  
    ru: {
      'check.left': 'Проверено', 'check.idle': 'проверка не запускалась', 'ru.regions': 'Сегменты', 'ru.custom-ph': 'Свои домены через запятую (необязательно)',
      'dash.manage': 'Управление', 'pool.refresh-btn': 'Обновить ключи', 'pool.check-btn': 'Проверить ключи', 'mesh.ping-btn': 'Пинг меш',
      'nav.warp': 'WARP', 'warp.head': 'Резервный канал Cloudflare WARP',       'nav.dash': 'Обзор', 'nav.keys': 'Ключи', 'nav.devices': 'Устройства',
      'nav.connect': 'Внешний доступ', 'nav.rusegment': 'Ру-сегмент', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Меш-сеть', 'nav.mesh-join': 'Подключение', 'nav.mesh-topo': 'Топология', 'nav.mesh-routes': 'Маршруты',
      'nav.update': 'Обновление', 'nav.versions': 'Версии', 'nav.service': 'Сервис', 'nav.settings': 'Сервер', 'nav.security': 'Безопасность', 'nav.logs': 'Логи',
      // A-1040 «Кот-смотритель»: вкладка «Сервис»
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё', 'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка', 'svc.diag.c2': 'Статус', 'svc.diag.c3': 'Время', 'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок', 'svc.diag.bad': 'проблема', 'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить', 'svc.speed.ping': 'Пинг', 'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача', 'svc.speed.target': 'Сервер', 'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с', 'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку', 'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:', 'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап', 'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить', 'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива', 'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️', 'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      // A-120/A-121/A-122/A-123 «Кот-диспетчер»: новые приборы «Сервиса».
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер', 'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:', 'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза', 'svc.fo.vless': 'VLESS-пул', 'svc.fo.reserve': 'резерв MASQUE/WARP', 'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления', 'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)', 'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет', 'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать', 'svc.exp.copy': 'Копировать', 'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾', 'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание', 'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать', 'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив', 'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'nav.group.home': 'Домашний прокси', 'nav.group.upd': 'Обновления', 'nav.group.set': 'Настройки',
      'g.you': 'Вы', 'g.yours': 'ваш', 'status.on': 'онлайн', 'status.off': 'оффлайн', 'status.warn': 'нестабильно',
      'status.online': 'работает', 'status.stopped': 'остановлен', 'status.active': 'активен', 'status.dead': 'мёртв',
      'status.bad': 'плохой', 'status.slow': 'медлен.', 'status.noip': 'noip', 'status.ok': 'ок', 'status.final': 'финал',
      'status.direct': 'direct', 'status.enabled': 'включено', 'status.disabled': 'выключено',
      'btn.vpn-off': '🌀 Включить VPN', 'btn.vpn-on': '🌀 VPN вкл', 'btn.rotate': '🎲 Сменить ключ',
      'btn.copy': '📋 Копировать', 'btn.save': 'Сохранить', 'btn.login': '🔑 Войти', 'btn.logout': 'Выйти',
      'k.keys': 'ключей: ', 'k.empty': 'ключей пока нет', 'k.mine': 'свой', 'k.github': 'github',
      'k.add-ok': 'Ключ добавлен 🐾', 'k.add-err': 'Ошибка добавления', 'k.need-vless': 'Нужна vless:// ссылка',
      'k.active-ok': 'активен 🐾', 'k.active-err': 'Не удалось активировать', 'k.clean-ok': 'Мёртвые ключи удалены 🐾',
      'k.set-active': 'Сделать активным',
      'd.empty': 'устройств пока нет',
      'c.on': 'включено', 'c.off': 'выключено', 'c.server': 'сервер', 'c.qr-na': 'QR недоступен', 'c.qr-na-off': 'QR недоступен офлайн',
      'c.secret-hint': 'Секреты видны только локально. Укажите X-Auth токен панели, если включён.',
      'ru.empty': 'проверка ещё не выполнялась', 'ru.avail': 'доступен', 'ru.unavail': 'недоступен', 'ru.all': 'все домены доступны ✅',
      'upd.avail': 'доступно', 'upd.cur': 'актуально', 'upd.msg-avail': 'Доступно обновление', 'upd.msg-cur': 'Установлена актуальная версия',
      'upd.checked': 'Проверено: ', 'upd.err': 'ошибка', 'upd.err-hint': 'Обновление не удалось — подробности видны администратору',
      'w.mesh-nodes': 'Узлов в сети:', 'w.mesh-exit': 'выход через', 'w.hub': 'хаб', 'w.mesh-none': 'Меш не подключён. Приглашение — во вкладке «Подключение».', 'w.ru': 'RU-доменов:', 'w.ru-ok': 'доступно',
      'mesh.connected': 'подключён', 'mesh.not': 'не подключён', 'mesh.member': 'участник', 'mesh.hub': 'хаб',
      'mesh.id-local': 'Invite выдаёт этот узел; пока его нет — идентификатор узла.',
      'routes.local': 'Маршруты меша применяются локально, без головного сервера.',
      'mesh.no-nodes': 'узлов нет — добавьте первый', 'mesh.node': 'узел',
      'routes.empty': 'маршрутов пока нет', 'routes.active': 'активен', 'routes.off': 'выкл',

      'sec.on': 'включён', 'sec.off': 'выключен', 'sec.access': 'LAN-only: ', 'sec.da': 'да', 'sec.no': 'нет', 'sec.blk': 'блок',
      'sec.rat': 'вкл', 'sec.rat-off': 'выкл',
      'log.empty': 'лог пуст', 'rec.empty': 'восстановлений не было',
      'log.err': 'лог недоступен:',
      'rec.err': 'журнал недоступен:',
      't.err': 'Сервер недоступен', 't.err-gen': 'Ошибка', 't.action-ok': 'Готово 🐾',
      'inv.need': 'Вставьте invite-код меша', 'inv.bad': 'invite не похож на aurora://invite — проверьте код',
      'inv.add-ok': 'Узел добавлен в меш 🕸️', 'inv.add-err': 'Не удалось подключиться', 'inv.leave-none': 'Нет узлов для отключения',
      'inv.leave-ok': 'Узлы удалены, вышли из меша 🕸️', 'inv.leave-err': 'Ошибка отключения', 'inv.regen-ok': 'Invite обновлён 🔄',
      'inv.regen-err': 'Не удалось', 'inv.copy-ok': 'Invite скопирован 🔗', 'inv.empty': 'Invite пока недоступен',
      'inv.topology': 'Топология обновлена 🕸️',
      'set.saved': 'Настройки сохранены 🐾', 'set.save-err': 'Ошибка сохранения',
      'sec.need-token': 'Введите токен', 'sec.accept': 'Токен принят, панель разблокирована 🛡️', 'sec.reject': 'Токен не принят (401)',
      'sec.logout': 'Выход выполнен', 'sec.rotate-ok': 'Reality-ключи ротированы 🔄', 'sec.rotate-na': 'Ротация недоступна в этой сборке',
      'upd.run-ok': 'Проверка запущена (фоново)', 'upd.check-err': 'Ошибка проверки', 'upd.apply-ok': 'Обновление запущено ⬆️',
      'upd.apply-err': 'Не удалось запустить', 'upd.admin': 'Управление каналом обновлений — в админ-панели 🐾',
      'vpn.on': 'VPN включён 🌀', 'vpn.off': 'VPN выключен', 'vpn.err': 'Ошибка', 'rot.ok': 'Ключ ротирован 🎲', 'rot.err': 'Не удалось ротировать',
      'pool.refresh': 'Пул обновлён 🔄', 'pool.check': 'Проверка ключей запущена в фоне 🧪', 'mesh.ping': 'Пинг меш запущен 📡',
      'copy.link-ok': 'Ссылка скопирована 📋', 'copy.link-na': 'Ссылка пока недоступна', 'ru.done': 'Проверка завершена 🇷🇺',
      'ru.run': 'Проверка запущена', 'ru.failonly': '💀 Только проблемы', 'ru.failonly-on': '💀 Только проблемы ✓',
      'tg.restarted': 'TG-WS перезапущен ✈️', 'tg.restart-err': 'Ошибка рестарта',
      'fmt.kb': 'КБ', 'fmt.mb': 'МБ', 'fmt.gb': 'ГБ', 'fmt.ul': 'Безлимит',
      'fmt.s': ' с', 'fmt.min': ' мин', 'fmt.h': ' ч', 'fmt.d': ' д',
      'dash.mode': 'Режим', 'dash.ip': 'Выходной IP', 'dash.conns': 'Соединения', 'dash.traffic': 'Трафик ↓ / ↑', 'dash.mesh-nodes': 'Меш-узлов',
      'upd.details': 'Подробнее', 'upd.now': 'Обновить', 'w.proxy': 'Состояние прокси', 'w.check-ru': 'Проверить',
      'keys.uri-ph': 'vless://… вставьте свою ссылку (Reality)', 'keys.add': 'Свой ключ', 'keys.clean': 'Очистить мёртвые', 'keys.src': 'github + свои',
      'th.tag': 'Тег', 'th.source': 'Источник', 'th.status': 'Статус', 'th.ping': 'Пинг', 'th.exit': 'Exit IP', 'th.sites': 'Sites',
      'dev.head': 'Устройства в сети', 'th.device': 'Устройство', 'th.conn': 'Conn', 'th.dl': '↓ Скачано', 'th.ul': '↑ Отдано',
      'cx.head': 'Подключение извне', 'cx.hint': 'Готовая vless-ссылка на ваш прокси. Вставьте её в v2rayN / v2rayNG / NekoBox — и трафик пойдёт через этот сервер откуда угодно.', 'cx.addr': 'Адрес', 'cx.port': 'Порт', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'частично', 'ru.hint': 'Доступность российских ресурсов напрямую с сервера (без VPN). Если сегмент работает — RU-сайты открываются без прокси.', 'ru.ok': 'Доступно', 'ru.bad': 'Проблемы', 'ru.med': 'Медиана', 'ru.ts': 'Проверено',
      'ru.check-now': 'Проверить сейчас', 'th.domain': 'Домен', 'th.time': 'Время',
      'tgws.head': 'Telegram WS-прокси', 'tgws.proc': 'Процесс', 'tgws.secret': 'Секрет', 'tgws.restart': 'Рестарт TG-WS',
      'tgws.link': 'Ссылка для клиента',
      'tgws.copy': 'Копировать',
      'mj.head': 'Подключение к меш-сети', 'mj.p': 'Ваш прокси может быть частью приватной меш-сети Aurora. Это даёт доступ к эксклюзивным локациям других участников, автоматический обход блокировок и резервные маршруты.',
      'mj.invite-ph': 'Вставьте invite-код меша (например: aurora-home-a1b2c3d4)', 'mj.join': 'Подключиться', 'mj.st': 'Статус меша', 'mj.name': 'Имя меша', 'mj.role': 'Роль',
      'mj.nodes': 'Узлов доступно', 'mj.ping': 'Пинг до хаба', 'mj.enc': 'Шифрование', 'mj.what': 'Что даёт меш',
      'mj.leave': 'Покинуть меш', 'mj.regen': 'Обновить invite',
      'mt.hint': 'Ваш прокси (в центре) и узлы других участников меша. Соединения активны, если трафик ходит через них.',
      'mrt.hint': 'Правила, какой трафик через какой узел выходит в интернет. Порядок — сверху вниз.', 'th.what': 'Что', 'th.via': 'Куда', 'th.proto': 'Протокол',
      'th.date': 'Дата',
      'upd.apply': 'Обновить сейчас', 'upd.auto': 'Автообновление', 'upd.auto-hint': 'Обновление производится из GitHub-релизов. Бинарник скачивается, проверяется, заменяется атомарно — прокси перезапускается за пару секунд.',
      'upd.src': 'Источник обновлений', 'th.param': 'Параметр', 'upd.repo': 'Репозиторий', 'upd.sig': 'Проверка подписи', 'upd.rollback': 'Откат при сбое',
      'upd.check-now': 'Проверить сейчас', 'upd.stable': 'stable — только стабильные', 'upd.rc': 'rc — кандидаты в релиз', 'upd.nightly': 'nightly — ночные сборки',
      'upd.mode-auto': 'Автообновление включено', 'upd.mode-notify': 'Только уведомлять', 'upd.mode-off': 'Не проверять',
      'ver.head': 'История версий',
      'set.head': 'Параметры сервера', 'set.host': 'Хост', 'set.port': 'Xray-порт', 'set.ver': 'Версия', 'set.uptime': 'Аптайм',
      'set.common': 'Общие', 'set.vis': 'Видимость вкладок', 'set.show-mesh': 'Включить меш-сеть', 'set.mesh': 'Меш', 'set.name-ph': 'Название сервера', 'set.meshid-ph': 'ID меша', 'set.copy-invite': 'Копировать invite',
      'sec.hint': 'Admin-токен панели и Reality-ключи внешнего доступа. Меняется на живой конфиг.', 'sec.panel': 'Панель', 'sec.tok-ph': 'Admin-токен (Bearer) — нужен для POST /api/*', 'sec.acc-v': 'Access', 'sec.pbk-ph': 'public key', 'sec.rotate': 'Ротация ключей',
      'log.head': 'Системный лог', 'log.loading': 'загрузка…', 'log.refresh': 'Обновить', 'log.download': 'Скачать', 'rclog.head': 'Журнал recovery',
      'th.node': 'Узел', 'th.region': 'Регион', 'th.route': 'Маршрут', 'sec.tok': 'Admin-токен', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery на связи: котик сам следит за ключами (лимит, регион, соединения) и переключит канал, если ключ отвалится. Здесь появятся записи о каждом переключении.', 'sec.tok-hint': 'Админ-токен — это ваш пароль панели. Он задаётся при первом запуске (мастер) и хранится в data/settings.json или переменной AURORA_UI_TOKEN. Введите его здесь один раз — и кнопки заработают.', 'sec.2fa-on': 'Включить 2FA', 'sec.2fa-off': 'Выключить 2FA',
    'dev.conn': 'Подключения к прокси',
    'nav.conn': 'Подключения',
    'nav.keys-proxy': 'Ключи прокси',

    },  
    en: {
      'check.left': 'Checked', 'check.idle': 'no check run yet', 'ru.regions': 'Segments', 'ru.custom-ph': 'Custom domains, comma separated (optional)',
      'dash.manage': 'Manage', 'pool.refresh-btn': 'Refresh keys', 'pool.check-btn': 'Check keys', 'mesh.ping-btn': 'Mesh ping',
      'nav.warp': 'WARP', 'warp.head': 'Cloudflare WARP reserve channel',       'nav.dash': 'Dashboard', 'nav.keys': 'Keys', 'nav.devices': 'Devices',
      'nav.connect': 'External access', 'nav.rusegment': 'RU segment', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Mesh', 'nav.mesh-join': 'Connect', 'nav.mesh-topo': 'Topology', 'nav.mesh-routes': 'Routes',
      'nav.update': 'Update', 'nav.versions': 'Versions', 'nav.settings': 'Server', 'nav.security': 'Security', 'nav.logs': 'Logs',
      'nav.group.home': 'Home proxy', 'nav.group.upd': 'Updates', 'nav.group.set': 'Settings',
      'g.you': 'You', 'g.yours': 'yours', 'status.on': 'online', 'status.off': 'offline', 'status.warn': 'unstable',
      'status.online': 'running', 'status.stopped': 'stopped', 'status.active': 'active', 'status.dead': 'dead',
      'status.bad': 'bad', 'status.slow': 'slow', 'status.noip': 'noip', 'status.ok': 'ok', 'status.final': 'final',
      'status.direct': 'direct', 'status.enabled': 'enabled', 'status.disabled': 'disabled',
      'btn.vpn-off': '🌀 Enable VPN', 'btn.vpn-on': '🌀 VPN on', 'btn.rotate': '🎲 Rotate key',
      'btn.copy': '📋 Copy', 'btn.save': 'Save', 'btn.login': '🔑 Sign in', 'btn.logout': 'Sign out',
      'k.keys': 'keys: ', 'k.empty': 'no keys yet', 'k.mine': 'mine', 'k.github': 'github',
      'k.add-ok': 'Key added 🐾', 'k.add-err': 'Add failed', 'k.need-vless': 'A vless:// link is required',
      'k.active-ok': 'active 🐾', 'k.active-err': 'Could not activate', 'k.clean-ok': 'Dead keys removed 🐾',
      'k.set-active': 'Make active',
      'd.empty': 'no devices yet',
      'c.on': 'enabled', 'c.off': 'disabled', 'c.server': 'server', 'c.qr-na': 'QR unavailable', 'c.qr-na-off': 'QR offline unavailable',
      'c.secret-hint': 'Secrets are only visible locally. Provide the panel X-Auth token if enabled.',
      'ru.empty': 'check not run yet', 'ru.avail': 'available', 'ru.unavail': 'unavailable', 'ru.all': 'all domains available ✅',
      'upd.avail': 'available', 'upd.cur': 'up to date', 'upd.msg-avail': 'Update available', 'upd.msg-cur': 'Up to date',
      'upd.checked': 'Checked: ', 'upd.err': 'error', 'upd.err-hint': 'Update failed - details are visible to the administrator',
      'w.mesh-nodes': 'Mesh nodes:', 'w.mesh-exit': 'exit via', 'w.hub': 'hub', 'w.mesh-none': 'Mesh not connected. Invite is in the "Connect" tab.', 'w.ru': 'RU domains:', 'w.ru-ok': 'available',
      'mesh.connected': 'connected', 'mesh.not': 'not connected', 'mesh.member': 'member', 'mesh.hub': 'hub',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',
      'mesh.no-nodes': 'no nodes yet — add the first one', 'mesh.node': 'node',
      'routes.empty': 'no routes yet', 'routes.active': 'active', 'routes.off': 'off',
      'sec.on': 'enabled', 'sec.off': 'disabled', 'sec.access': 'LAN-only: ', 'sec.da': 'yes', 'sec.no': 'no', 'sec.blk': 'block',
      'sec.rat': 'on', 'sec.rat-off': 'off',
      'log.empty': 'log is empty', 'rec.empty': 'no recoveries',
      'log.err': 'log unavailable:',
      'rec.err': 'journal unavailable:',
      't.err': 'Server unavailable', 't.err-gen': 'Error', 't.action-ok': 'Done 🐾',
      'inv.need': 'Paste the mesh invite code', 'inv.bad': 'invite does not look like aurora://invite — check the code',
      'inv.add-ok': 'Node added to mesh 🕸️', 'inv.add-err': 'Could not connect', 'inv.leave-none': 'No nodes to disconnect',
      'inv.leave-ok': 'Nodes removed, left the mesh 🕸️', 'inv.leave-err': 'Disconnect error', 'inv.regen-ok': 'Invite regenerated 🔄',
      'inv.regen-err': 'Failed', 'inv.copy-ok': 'Invite copied 🔗', 'inv.empty': 'Invite not available yet',
      'inv.topology': 'Topology updated 🕸️',
      'set.saved': 'Settings saved 🐾', 'set.save-err': 'Save error',
      'sec.need-token': 'Enter the token', 'sec.accept': 'Token accepted, panel unlocked 🛡️', 'sec.reject': 'Token rejected (401)',
      'sec.logout': 'Signed out', 'sec.rotate-ok': 'Reality keys rotated 🔄', 'sec.rotate-na': 'Rotation unavailable in this build',
      'upd.run-ok': 'Check started (background)', 'upd.check-err': 'Check error', 'upd.apply-ok': 'Update started ⬆️',
      'upd.apply-err': 'Could not start', 'upd.admin': 'Update channel is managed in the admin panel 🐾',
      'vpn.on': 'VPN on 🌀', 'vpn.off': 'VPN off', 'vpn.err': 'Error', 'rot.ok': 'Key rotated 🎲', 'rot.err': 'Could not rotate',
      'pool.refresh': 'Pool refreshed 🔄', 'pool.check': 'Key check started in background 🧪', 'mesh.ping': 'Mesh ping started 📡',
      'copy.link-ok': 'Link copied 📋', 'copy.link-na': 'Link not available yet', 'ru.done': 'Check finished 🇷🇺',
      'ru.run': 'Check started', 'ru.failonly': '💀 Only issues', 'ru.failonly-on': '💀 Only issues ✓',
      'tg.restarted': 'TG-WS restarted ✈️', 'tg.restart-err': 'Restart error',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'Unlimited',
      'fmt.s': ' s', 'fmt.min': ' min', 'fmt.h': ' h', 'fmt.d': ' d',
      'dash.mode': 'Mode', 'dash.ip': 'Exit IP', 'dash.conns': 'Connections', 'dash.traffic': 'Traffic ↓ / ↑', 'dash.mesh-nodes': 'Mesh nodes',
      'upd.details': 'Details', 'upd.now': 'Update', 'w.proxy': 'Proxy status', 'w.check-ru': 'Check',
      'keys.uri-ph': 'vless://… paste your link (Reality)', 'keys.add': 'Add key', 'keys.clean': 'Remove dead', 'keys.src': 'github + mine',
      'th.tag': 'Tag', 'th.source': 'Source', 'th.status': 'Status', 'th.ping': 'Ping', 'th.exit': 'Exit IP', 'th.sites': 'Sites',
      'dev.head': 'Devices on network', 'th.device': 'Device', 'th.conn': 'Conn', 'th.dl': '↓ Downloaded', 'th.ul': '↑ Uploaded',
      'cx.head': 'External connection', 'cx.hint': 'Ready vless-link to your proxy. Paste it in v2rayN / v2rayNG / NekoBox — and traffic will go through this server from anywhere.', 'cx.addr': 'Address', 'cx.port': 'Port', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'partial', 'ru.hint': 'Availability of Russian resources directly from the server (without VPN). If the segment works — RU sites open without proxy.', 'ru.ok': 'Available', 'ru.bad': 'Issues', 'ru.med': 'Median', 'ru.ts': 'Checked',
      'ru.check-now': 'Check now', 'th.domain': 'Domain', 'th.time': 'Time',
      'tgws.head': 'Telegram WS-proxy', 'tgws.proc': 'Process', 'tgws.secret': 'Secret', 'tgws.restart': 'Restart TG-WS',
      'tgws.link': 'Client link',
      'tgws.copy': 'Copy',
      'mj.head': 'Join mesh network', 'mj.p': 'Your proxy can be part of the private Aurora mesh network. It gives access to exclusive locations of other members, automatic blocking bypass and backup routes.',
      'mj.invite-ph': 'Paste mesh invite code (e.g.: aurora-home-a1b2c3d4)', 'mj.join': 'Connect', 'mj.st': 'Mesh status', 'mj.name': 'Mesh name', 'mj.role': 'Role',
      'mj.nodes': 'Nodes available', 'mj.ping': 'Ping to hub', 'mj.enc': 'Encryption', 'mj.what': 'What mesh gives',
      'mj.leave': 'Leave mesh', 'mj.regen': 'Update invite',
      'mt.hint': 'Your proxy (in the center) and nodes of other mesh members. Connections are active if traffic goes through them.',
      'mrt.hint': 'Rules for which traffic goes to the internet via which node. Order is top to bottom.', 'th.what': 'What', 'th.via': 'Where', 'th.proto': 'Protocol',
      'th.date': 'Date',
      'upd.apply': 'Update now', 'upd.auto': 'Auto-update', 'upd.auto-hint': 'Update is performed from GitHub releases. Binary is downloaded, verified, replaced atomically — proxy restarts in a couple of seconds.',
      'upd.src': 'Update source', 'th.param': 'Parameter', 'upd.repo': 'Repository', 'upd.sig': 'Signature check', 'upd.rollback': 'Rollback on failure',
      'upd.check-now': 'Check now', 'upd.stable': 'stable — stable only', 'upd.rc': 'rc — release candidates', 'upd.nightly': 'nightly — nightly builds',
      'upd.mode-auto': 'Auto-update enabled', 'upd.mode-notify': 'Notify only', 'upd.mode-off': 'Do not check',
      'ver.head': 'Version history',
      'set.head': 'Server parameters', 'set.host': 'Host', 'set.port': 'Xray port', 'set.ver': 'Version', 'set.uptime': 'Uptime',
      'set.common': 'Common', 'set.vis': 'Tab visibility', 'set.show-mesh': 'Enable mesh network', 'set.mesh': 'Mesh', 'set.name-ph': 'Server name', 'set.meshid-ph': 'Mesh ID', 'set.copy-invite': 'Copy invite',
      'sec.hint': 'Admin panel token and external Reality keys. Changes live config.', 'sec.panel': 'Panel', 'sec.tok-ph': 'Admin token (Bearer) — needed for POST /api/*', 'sec.acc-v': 'Access', 'sec.pbk-ph': 'public key', 'sec.rotate': 'Rotate keys',
      'log.head': 'System log', 'log.loading': 'loading…', 'log.refresh': 'Refresh', 'log.download': 'Download', 'rclog.head': 'Recovery journal',
      'th.node': 'Node', 'th.region': 'Region', 'th.route': 'Route', 'sec.tok': 'Admin token', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery is on duty: the cat watches the keys (limit, region, connections) and switches the tunnel itself if a key drops. Every switch is logged here.', 'sec.tok-hint': 'The admin token is your panel password. It is set on first run (wizard) and stored in data/settings.json or the AURORA_UI_TOKEN env var. Enter it once here and the buttons will work.', 'sec.2fa-on': 'Enable 2FA', 'sec.2fa-off': 'Disable 2FA',
    'dev.conn': 'Proxy connections',
    'nav.conn': 'Connections',
    'nav.keys-proxy': 'Proxy keys',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',

    },  
    es: {
      'check.left': 'Comprobado', 'check.idle': 'sin comprobación aún', 'ru.regions': 'Segmentos', 'ru.custom-ph': 'Dominios propios separados por comas (opcional)',
      'dash.manage': 'Gestión', 'pool.refresh-btn': 'Actualizar claves', 'pool.check-btn': 'Comprobar claves', 'mesh.ping-btn': 'Ping mesh',
      'nav.warp': 'WARP', 'warp.head': 'Canal de reserva Cloudflare WARP',       'nav.dash': 'Panel', 'nav.keys': 'Claves', 'nav.devices': 'Dispositivos',
      'nav.connect': 'Acceso externo', 'nav.rusegment': 'Segmento RU', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Red mesh', 'nav.mesh-join': 'Conexión', 'nav.mesh-topo': 'Topología', 'nav.mesh-routes': 'Rutas',
      'nav.update': 'Actualización', 'nav.versions': 'Versiones', 'nav.settings': 'Servidor', 'nav.security': 'Seguridad', 'nav.logs': 'Registros',
      'nav.group.home': 'Proxy doméstico', 'nav.group.upd': 'Actualizaciones', 'nav.group.set': 'Ajustes',
      'g.you': 'Usted', 'g.yours': 'suyo', 'status.on': 'en línea', 'status.off': 'desconectado', 'status.warn': 'inestable',
      'status.online': 'activo', 'status.stopped': 'detenido', 'status.active': 'activo', 'status.dead': 'muerto',
      'status.bad': 'malo', 'status.slow': 'lento', 'status.noip': 'noip', 'status.ok': 'ok', 'status.final': 'final',
      'status.direct': 'directo', 'status.enabled': 'activado', 'status.disabled': 'desactivado',
      'btn.vpn-off': '🌀 Activar VPN', 'btn.vpn-on': '🌀 VPN activa', 'btn.rotate': '🎲 Cambiar clave',
      'btn.copy': '📋 Copiar', 'btn.save': 'Guardar', 'btn.login': '🔑 Entrar', 'btn.logout': 'Salir',
      'k.keys': 'claves: ', 'k.empty': 'aún no hay claves', 'k.mine': 'propia', 'k.github': 'github',
      'k.add-ok': 'Clave añadida 🐾', 'k.add-err': 'Error al añadir', 'k.need-vless': 'Se necesita un enlace vless://',
      'k.active-ok': 'activa 🐾', 'k.active-err': 'No se pudo activar', 'k.clean-ok': 'Claves muertas eliminadas 🐾',
      'k.set-active': 'Hacer activa',
      'd.empty': 'aún no hay dispositivos',
      'c.on': 'activado', 'c.off': 'desactivado', 'c.server': 'servidor', 'c.qr-na': 'QR no disponible', 'c.qr-na-off': 'QR sin conexión no disponible',
      'c.secret-hint': 'Los secretos solo se ven localmente. Indique el token X-Auth si está activado.',
      'ru.empty': 'verificación pendiente', 'ru.avail': 'disponible', 'ru.unavail': 'no disponible', 'ru.all': 'todos los dominios disponibles ✅',
      'upd.avail': 'disponible', 'upd.cur': 'actualizado', 'upd.msg-avail': 'Actualización disponible', 'upd.msg-cur': 'Versión actual',
      'upd.checked': 'Comprobado: ', 'upd.err': 'error', 'upd.err-hint': 'Actualizacion fallida - los detalles son visibles para el administrador',
      'w.mesh-nodes': 'Nodos de mesh:', 'w.mesh-exit': 'salida por', 'w.hub': 'hub', 'w.mesh-none': 'Mesh no conectado. Invitación en la pestaña «Conexión».', 'w.ru': 'Dominios RU:', 'w.ru-ok': 'disponibles',
      'mesh.connected': 'conectado', 'mesh.not': 'no conectado', 'mesh.member': 'miembro', 'mesh.hub': 'hub',
      'mesh.no-nodes': 'sin nodos — añada el primero', 'mesh.node': 'nodo',
      'routes.empty': 'aún no hay rutas', 'routes.active': 'activo', 'routes.off': 'apagado',
      'sec.on': 'activado', 'sec.off': 'desactivado', 'sec.access': 'Solo LAN: ', 'sec.da': 'sí', 'sec.no': 'no', 'sec.blk': 'bloqueo',
      'sec.rat': 'on', 'sec.rat-off': 'off',
      'log.empty': 'registro vacío', 'rec.empty': 'no hubo recuperaciones',
      'log.err': 'registro no disponible:',
      'rec.err': 'journal no disponible:',
      't.err': 'Servidor no disponible', 't.err-gen': 'Error', 't.action-ok': 'Hecho 🐾',
      'inv.need': 'Pegue el código de invitación', 'inv.bad': 'invitación no parece aurora://invite — revise el código',
      'inv.add-ok': 'Nodo añadido a mesh 🕸️', 'inv.add-err': 'No se pudo conectar', 'inv.leave-none': 'No hay nodos para desconectar',
      'inv.leave-ok': 'Nodos eliminados, salió de mesh 🕸️', 'inv.leave-err': 'Error al desconectar', 'inv.regen-ok': 'Invitación renovada 🔄',
      'inv.regen-err': 'Error', 'inv.copy-ok': 'Invitación copiada 🔗', 'inv.empty': 'Invitación aún no disponible',
      'inv.topology': 'Topología actualizada 🕸️',
      'set.saved': 'Ajustes guardados 🐾', 'set.save-err': 'Error al guardar',
      'sec.need-token': 'Introduzca el token', 'sec.accept': 'Token aceptado, panel desbloqueado 🛡️', 'sec.reject': 'Token rechazado (401)',
      'sec.logout': 'Sesión cerrada', 'sec.rotate-ok': 'Claves Reality rotadas 🔄', 'sec.rotate-na': 'Rotación no disponible en esta versión',
      'upd.run-ok': 'Comprobación iniciada (fondo)', 'upd.check-err': 'Error de comprobación', 'upd.apply-ok': 'Actualización iniciada ⬆️',
      'upd.apply-err': 'No se pudo iniciar', 'upd.admin': 'El canal de actualizaciones se gestiona en el panel de administración 🐾',
      'vpn.on': 'VPN activada 🌀', 'vpn.off': 'VPN desactivada', 'vpn.err': 'Error', 'rot.ok': 'Clave rotada 🎲', 'rot.err': 'No se pudo rotar',
      'pool.refresh': 'Pool actualizado 🔄', 'pool.check': 'Comprobación de claves en segundo plano 🧪', 'mesh.ping': 'Ping de mesh iniciado 📡',
      'copy.link-ok': 'Enlace copiado 📋', 'copy.link-na': 'Enlace aún no disponible', 'ru.done': 'Verificación finalizada 🇷🇺',
      'ru.run': 'Verificación iniciada', 'ru.failonly': '💀 Solo problemas', 'ru.failonly-on': '💀 Solo problemas ✓',
      'tg.restarted': 'TG-WS reiniciado ✈️', 'tg.restart-err': 'Error de reinicio',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'Ilimitado',
      'fmt.s': ' s', 'fmt.min': ' min', 'fmt.h': ' h', 'fmt.d': ' d',
      'dash.mode': 'Modo', 'dash.ip': 'IP de salida', 'dash.conns': 'Conexiones', 'dash.traffic': 'Tráfico ↓ / ↑', 'dash.mesh-nodes': 'Nodos mesh',
      'upd.details': 'Detalles', 'upd.now': 'Actualizar', 'w.proxy': 'Estado del proxy', 'w.check-ru': 'Comprobar',
      'keys.uri-ph': 'vless://… pega tu enlace (Reality)', 'keys.add': 'Añadir clave', 'keys.clean': 'Limpiar muertas', 'keys.src': 'github + propias',
      'th.tag': 'Etiqueta', 'th.source': 'Fuente', 'th.status': 'Estado', 'th.ping': 'Ping', 'th.exit': 'IP de salida', 'th.sites': 'Sites',
      'dev.head': 'Dispositivos en la red', 'th.device': 'Dispositivo', 'th.conn': 'Conn', 'th.dl': '↓ Descargado', 'th.ul': '↑ Subido',
      'cx.head': 'Conexión externa', 'cx.hint': 'Enlace vless listo para tu proxy. Pégalo en v2rayN / v2rayNG / NekoBox — y el tráfico pasará por este servidor desde cualquier lugar.', 'cx.addr': 'Dirección', 'cx.port': 'Puerto', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'parcial', 'ru.hint': 'Disponibilidad de recursos rusos directamente desde el servidor (sin VPN). Si el segmento funciona — los sitios RU abren sin proxy.', 'ru.ok': 'Disponible', 'ru.bad': 'Problemas', 'ru.med': 'Mediana', 'ru.ts': 'Comprobado',
      'ru.check-now': 'Comprobar ahora', 'th.domain': 'Dominio', 'th.time': 'Tiempo',
      'tgws.head': 'Proxy WS de Telegram', 'tgws.proc': 'Proceso', 'tgws.secret': 'Secreto', 'tgws.restart': 'Reiniciar TG-WS',
      'tgws.link': 'Enlace para el cliente',
      'tgws.copy': 'Copiar',
      'mj.head': 'Conectar a la red mesh', 'mj.p': 'Tu proxy puede ser parte de la red mesh privada Aurora. Da acceso a ubicaciones exclusivas de otros miembros, bypass automático de bloqueos y rutas de respaldo.',
      'mj.invite-ph': 'Pega el código de invite del mesh (p. ej.: aurora-home-a1b2c3d4)', 'mj.join': 'Conectar', 'mj.st': 'Estado del mesh', 'mj.name': 'Nombre del mesh', 'mj.role': 'Rol',
      'mj.nodes': 'Nodos disponibles', 'mj.ping': 'Ping al hub', 'mj.enc': 'Cifrado', 'mj.what': 'Qué da el mesh',
      'mj.leave': 'Salir del mesh', 'mj.regen': 'Actualizar invite',
      'mt.hint': 'Tu proxy (en el centro) y los nodos de otros miembros del mesh. Las conexiones están activas si el tráfico pasa por ellos.',
      'mrt.hint': 'Reglas de qué tráfico sale a internet por cada nodo. Orden de arriba a abajo.', 'th.what': 'Qué', 'th.via': 'Dónde', 'th.proto': 'Protocolo',
      'th.date': 'Fecha',
      'upd.apply': 'Actualizar ahora', 'upd.auto': 'Auto-actualización', 'upd.auto-hint': 'La actualización se realiza desde los lanzamientos de GitHub. El binario se descarga, verifica y reemplaza atómicamente — el proxy se reinicia en un par de segundos.',
      'upd.src': 'Fuente de actualización', 'th.param': 'Parámetro', 'upd.repo': 'Repositorio', 'upd.sig': 'Verificación de firma', 'upd.rollback': 'Reversión en fallo',
      'upd.check-now': 'Comprobar ahora', 'upd.stable': 'stable — solo estables', 'upd.rc': 'rc — candidatos de lanzamiento', 'upd.nightly': 'nightly — compilaciones nocturnas',
      'upd.mode-auto': 'Auto-actualización activada', 'upd.mode-notify': 'Solo notificar', 'upd.mode-off': 'No comprobar',
      'ver.head': 'Historial de versiones',
      'set.head': 'Parámetros del servidor', 'set.host': 'Host', 'set.port': 'Puerto Xray', 'set.ver': 'Versión', 'set.uptime': 'Uptime',
      'set.common': 'General', 'set.vis': 'Visibilidad de pestañas', 'set.show-mesh': 'Activar red mesh', 'set.mesh': 'Mesh', 'set.name-ph': 'Nombre del servidor', 'set.meshid-ph': 'ID del mesh', 'set.copy-invite': 'Copiar invite',
      'sec.hint': 'Token de administración y claves Reality externas. Cambia la configuración en vivo.', 'sec.panel': 'Panel', 'sec.tok-ph': 'Token admin (Bearer) — necesario para POST /api/*', 'sec.acc-v': 'Acceso', 'sec.pbk-ph': 'clave pública', 'sec.rotate': 'Rotar claves',
      'log.head': 'Registro del sistema', 'log.loading': 'cargando…', 'log.refresh': 'Actualizar', 'log.download': 'Descargar', 'rclog.head': 'Registro de recovery',
      'th.node': 'Nodo', 'th.region': 'Región', 'th.route': 'Ruta', 'sec.tok': 'Token admin', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery en marcha: el gato vigila las claves (limite, region, conexiones) y cambia el tunel si una cae. Aqui veras cada cambio.', 'sec.tok-hint': 'El token de admin es tu contraseña del panel. Se define en el primer arranque (asistente) y se guarda en data/settings.json o en la variable AURORA_UI_TOKEN. Introdúcelo una vez aquí.', 'sec.2fa-on': 'Activar 2FA', 'sec.2fa-off': 'Desactivar 2FA',
    'dev.conn': 'Conexiones al proxy',
    'nav.conn': 'Conexiones',
    'nav.keys-proxy': 'Claves del proxy',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    de: {
      'check.left': 'Geprüft', 'check.idle': 'noch keine Prüfung', 'ru.regions': 'Segmente', 'ru.custom-ph': 'Eigene Domains, durch Komma getrennt (optional)',
      'dash.manage': 'Verwaltung', 'pool.refresh-btn': 'Schlüssel aktualisieren', 'pool.check-btn': 'Schlüssel prüfen', 'mesh.ping-btn': 'Mesh-Ping',
      'nav.warp': 'WARP', 'warp.head': 'Cloudflare-WARP-Reservekanal',       'nav.dash': 'Übersicht', 'nav.keys': 'Schlüssel', 'nav.devices': 'Geräte',
      'nav.connect': 'Externer Zugriff', 'nav.rusegment': 'RU-Segment', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Mesh', 'nav.mesh-join': 'Verbinden', 'nav.mesh-topo': 'Topologie', 'nav.mesh-routes': 'Routen',
      'nav.update': 'Update', 'nav.versions': 'Versionen', 'nav.settings': 'Server', 'nav.security': 'Sicherheit', 'nav.logs': 'Logs',
      'nav.group.home': 'Heim-Proxy', 'nav.group.upd': 'Updates', 'nav.group.set': 'Einstellungen',
      'g.you': 'Sie', 'g.yours': 'Ihres', 'status.on': 'online', 'status.off': 'offline', 'status.warn': 'instabil',
      'status.online': 'läuft', 'status.stopped': 'gestoppt', 'status.active': 'aktiv', 'status.dead': 'tot',
      'status.bad': 'schlecht', 'status.slow': 'langsam', 'status.noip': 'noip', 'status.ok': 'ok', 'status.final': 'final',
      'status.direct': 'direkt', 'status.enabled': 'aktiviert', 'status.disabled': 'deaktiviert',
      'btn.vpn-off': '🌀 VPN aktivieren', 'btn.vpn-on': '🌀 VPN an', 'btn.rotate': '🎲 Schlüssel wechseln',
      'btn.copy': '📋 Kopieren', 'btn.save': 'Speichern', 'btn.login': '🔑 Anmelden', 'btn.logout': 'Abmelden',
      'k.keys': 'Schlüssel: ', 'k.empty': 'noch keine Schlüssel', 'k.mine': 'eigener', 'k.github': 'github',
      'k.add-ok': 'Schlüssel hinzugefügt 🐾', 'k.add-err': 'Hinzufügen fehlgeschlagen', 'k.need-vless': 'Ein vless://-Link ist erforderlich',
      'k.active-ok': 'aktiv 🐾', 'k.active-err': 'Aktivierung fehlgeschlagen', 'k.clean-ok': 'Tote Schlüssel entfernt 🐾',
      'k.set-active': 'Aktivieren',
      'd.empty': 'noch keine Geräte',
      'c.on': 'aktiviert', 'c.off': 'deaktiviert', 'c.server': 'Server', 'c.qr-na': 'QR nicht verfügbar', 'c.qr-na-off': 'QR offline nicht verfügbar',
      'c.secret-hint': 'Geheimnisse sind nur lokal sichtbar. Geben Sie das X-Auth-Token an, falls aktiviert.',
      'ru.empty': 'Prüfung noch nicht durchgeführt', 'ru.avail': 'verfügbar', 'ru.unavail': 'nicht verfügbar', 'ru.all': 'alle Domains verfügbar ✅',
      'upd.avail': 'verfügbar', 'upd.cur': 'aktuell', 'upd.msg-avail': 'Update verfügbar', 'upd.msg-cur': 'Aktuelle Version installiert',
      'upd.checked': 'Geprüft: ', 'upd.err': 'Fehler', 'upd.err-hint': 'Aktualisierung fehlgeschlagen - Details sieht der Administrator',
      'w.mesh-nodes': 'Mesh-Knoten:', 'w.mesh-exit': 'Ausgang über', 'w.hub': 'Hub', 'w.mesh-none': 'Mesh nicht verbunden. Einladung im Tab „Verbinden“.', 'w.ru': 'RU-Domains:', 'w.ru-ok': 'verfügbar',
      'mesh.connected': 'verbunden', 'mesh.not': 'nicht verbunden', 'mesh.member': 'Mitglied', 'mesh.hub': 'Hub',
      'mesh.no-nodes': 'keine Knoten — fügen Sie den ersten hinzu', 'mesh.node': 'Knoten',
      'routes.empty': 'noch keine Routen', 'routes.active': 'aktiv', 'routes.off': 'aus',
      'sec.on': 'aktiviert', 'sec.off': 'deaktiviert', 'sec.access': 'Nur LAN: ', 'sec.da': 'ja', 'sec.no': 'nein', 'sec.blk': 'Block',
      'sec.rat': 'an', 'sec.rat-off': 'aus',
      'log.empty': 'Log ist leer', 'rec.empty': 'keine Wiederherstellungen',
      'log.err': 'Log nicht verfügbar:',
      'rec.err': 'Journal nicht verfügbar:',
      't.err': 'Server nicht verfügbar', 't.err-gen': 'Fehler', 't.action-ok': 'Fertig 🐾',
      'inv.need': 'Mesh-Einladungscode einfügen', 'inv.bad': 'Einladung sieht nicht nach aurora://invite aus — Code prüfen',
      'inv.add-ok': 'Knoten zum Mesh hinzugefügt 🕸️', 'inv.add-err': 'Verbinden fehlgeschlagen', 'inv.leave-none': 'Keine Knoten zum Trennen',
      'inv.leave-ok': 'Knoten entfernt, Mesh verlassen 🕸️', 'inv.leave-err': 'Fehler beim Trennen', 'inv.regen-ok': 'Einladung erneuert 🔄',
      'inv.regen-err': 'Fehler', 'inv.copy-ok': 'Einladung kopiert 🔗', 'inv.empty': 'Einladung noch nicht verfügbar',
      'inv.topology': 'Topologie aktualisiert 🕸️',
      'set.saved': 'Einstellungen gespeichert 🐾', 'set.save-err': 'Fehler beim Speichern',
      'sec.need-token': 'Token eingeben', 'sec.accept': 'Token akzeptiert, Panel entsperrt 🛡️', 'sec.reject': 'Token abgelehnt (401)',
      'sec.logout': 'Abgemeldet', 'sec.rotate-ok': 'Reality-Schlüssel rotiert 🔄', 'sec.rotate-na': 'Rotation in diesem Build nicht verfügbar',
      'upd.run-ok': 'Prüfung gestartet (Hintergrund)', 'upd.check-err': 'Prüffehler', 'upd.apply-ok': 'Update gestartet ⬆️',
      'upd.apply-err': 'Start fehlgeschlagen', 'upd.admin': 'Update-Kanal wird in der Admin-Panel verwaltet 🐾',
      'vpn.on': 'VPN aktiviert 🌀', 'vpn.off': 'VPN deaktiviert', 'vpn.err': 'Fehler', 'rot.ok': 'Schlüssel rotiert 🎲', 'rot.err': 'Rotation fehlgeschlagen',
      'pool.refresh': 'Pool aktualisiert 🔄', 'pool.check': 'Schlüsselprüfung im Hintergrund 🧪', 'mesh.ping': 'Mesh-Ping gestartet 📡',
      'copy.link-ok': 'Link kopiert 📋', 'copy.link-na': 'Link noch nicht verfügbar', 'ru.done': 'Prüfung abgeschlossen 🇷🇺',
      'ru.run': 'Prüfung gestartet', 'ru.failonly': '💀 Nur Probleme', 'ru.failonly-on': '💀 Nur Probleme ✓',
      'tg.restarted': 'TG-WS neu gestartet ✈️', 'tg.restart-err': 'Neustart-Fehler',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'Unbegrenzt',
      'fmt.s': ' s', 'fmt.min': ' min', 'fmt.h': ' h', 'fmt.d': ' d',
      'dash.mode': 'Modus', 'dash.ip': 'Exit-IP', 'dash.conns': 'Verbindungen', 'dash.traffic': 'Datenverkehr ↓ / ↑', 'dash.mesh-nodes': 'Mesh-Knoten',
      'upd.details': 'Details', 'upd.now': 'Aktualisieren', 'w.proxy': 'Proxy-Status', 'w.check-ru': 'Prüfen',
      'keys.uri-ph': 'vless://… füge deinen Link ein (Reality)', 'keys.add': 'Eigener Schlüssel', 'keys.clean': 'Tote entfernen', 'keys.src': 'github + eigene',
      'th.tag': 'Tag', 'th.source': 'Quelle', 'th.status': 'Status', 'th.ping': 'Ping', 'th.exit': 'Exit-IP', 'th.sites': 'Sites',
      'dev.head': 'Geräte im Netzwerk', 'th.device': 'Gerät', 'th.conn': 'Conn', 'th.dl': '↓ Heruntergeladen', 'th.ul': '↑ Hochgeladen',
      'cx.head': 'Externe Verbindung', 'cx.hint': 'Fertiger vless-Link zu deinem Proxy. Füge ihn in v2rayN / v2rayNG / NekoBox ein — der Datenverkehr läuft über diesen Server von überall.', 'cx.addr': 'Adresse', 'cx.port': 'Port', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'teilweise', 'ru.hint': 'Verfügbarkeit russischer Ressourcen direkt vom Server (ohne VPN). Wenn das Segment funktioniert — RU-Seiten öffnen sich ohne Proxy.', 'ru.ok': 'Verfügbar', 'ru.bad': 'Probleme', 'ru.med': 'Median', 'ru.ts': 'Geprüft',
      'ru.check-now': 'Jetzt prüfen', 'th.domain': 'Domain', 'th.time': 'Zeit',
      'tgws.head': 'Telegram-WS-Proxy', 'tgws.proc': 'Prozess', 'tgws.secret': 'Geheimnis', 'tgws.restart': 'TG-WS neu starten',
      'tgws.link': 'Link für den Client',
      'tgws.copy': 'Kopieren',
      'mj.head': 'Mesh-Netzwerk beitreten', 'mj.p': 'Dein Proxy kann Teil des privaten Aurora-Mesh sein. Das gibt Zugang zu exklusiven Standorten anderer Teilnehmer, automatische Umgehung von Sperren und Backup-Routen.',
      'mj.invite-ph': 'Mesh-Invite-Code einfügen (z. B.: aurora-home-a1b2c3d4)', 'mj.join': 'Verbinden', 'mj.st': 'Mesh-Status', 'mj.name': 'Mesh-Name', 'mj.role': 'Rolle',
      'mj.nodes': 'Knoten verfügbar', 'mj.ping': 'Ping zum Hub', 'mj.enc': 'Verschlüsselung', 'mj.what': 'Was das Mesh bringt',
      'mj.leave': 'Mesh verlassen', 'mj.regen': 'Invite aktualisieren',
      'mt.hint': 'Dein Proxy (in der Mitte) und die Knoten anderer Teilnehmer. Verbindungen sind aktiv, wenn der Datenverkehr darüber läuft.',
      'mrt.hint': 'Regeln, welcher Datenverkehr über welchen Knoten ins Internet geht. Reihenfolge von oben nach unten.', 'th.what': 'Was', 'th.via': 'Wohin', 'th.proto': 'Protokoll',
      'th.date': 'Datum',
      'upd.apply': 'Jetzt aktualisieren', 'upd.auto': 'Auto-Update', 'upd.auto-hint': 'Das Update kommt aus den GitHub-Releases. Der Binär wird heruntergeladen, verifiziert, atomar ersetzt — der Proxy startet in wenigen Sekunden neu.',
      'upd.src': 'Update-Quelle', 'th.param': 'Parameter', 'upd.repo': 'Repository', 'upd.sig': 'Signaturprüfung', 'upd.rollback': 'Rollback bei Fehler',
      'upd.check-now': 'Jetzt prüfen', 'upd.stable': 'stable — nur stabile', 'upd.rc': 'rc — Release-Kandidaten', 'upd.nightly': 'nightly — Nachtbuilds',
      'upd.mode-auto': 'Auto-Update aktiviert', 'upd.mode-notify': 'Nur benachrichtigen', 'upd.mode-off': 'Nicht prüfen',
      'ver.head': 'Versionshistorie',
      'set.head': 'Serverparameter', 'set.host': 'Host', 'set.port': 'Xray-Port', 'set.ver': 'Version', 'set.uptime': 'Uptime',
      'set.common': 'Allgemein', 'set.vis': 'Tab-Sichtbarkeit', 'set.show-mesh': 'Mesh-Netzwerk aktivieren', 'set.mesh': 'Mesh', 'set.name-ph': 'Servername', 'set.meshid-ph': 'Mesh-ID', 'set.copy-invite': 'Invite kopieren',
      'sec.hint': 'Admin-Token des Panels und externe Reality-Schlüssel. Änderung am laufenden Konfig.', 'sec.panel': 'Panel', 'sec.tok-ph': 'Admin-Token (Bearer) — nötig für POST /api/*', 'sec.acc-v': 'Zugriff', 'sec.pbk-ph': 'öffentlicher Schlüssel', 'sec.rotate': 'Schlüssel rotieren',
      'log.head': 'Systemlog', 'log.loading': 'laden…', 'log.refresh': 'Aktualisieren', 'log.download': 'Herunterladen', 'rclog.head': 'Recovery-Journal',
      'th.node': 'Knoten', 'th.region': 'Region', 'th.route': 'Route', 'sec.tok': 'Admin-Token', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery im Dienst: die Katze beobachtet die Keys (Limit, Region, Verbindungen) und schaltet selbst um. Jeder Wechsel steht hier.', 'sec.tok-hint': 'Das Admin-Token ist dein Panel-Passwort. Es wird beim ersten Start (Assistent) gesetzt und in data/settings.json bzw. AURORA_UI_TOKEN gespeichert. Einmal hier eintragen.', 'sec.2fa-on': '2FA aktivieren', 'sec.2fa-off': '2FA deaktivieren',
    'dev.conn': 'Proxy-Verbindungen',
    'nav.conn': 'Verbindungen',
    'nav.keys-proxy': 'Proxy-Schlüssel',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    fr: {
      'check.left': 'Vérifié', 'check.idle': 'aucune vérification', 'ru.regions': 'Segments', 'ru.custom-ph': 'Domaines personnalisés séparés par des virgules (optionnel)',
      'dash.manage': 'Gestion', 'pool.refresh-btn': 'Actualiser les clés', 'pool.check-btn': 'Vérifier les clés', 'mesh.ping-btn': 'Ping mesh',
      'nav.warp': 'WARP', 'warp.head': 'Canal de secours Cloudflare WARP',       'nav.dash': 'Tableau de bord', 'nav.keys': 'Clés', 'nav.devices': 'Appareils',
      'nav.connect': 'Accès externe', 'nav.rusegment': 'Segment RU', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Réseau mesh', 'nav.mesh-join': 'Connexion', 'nav.mesh-topo': 'Topologie', 'nav.mesh-routes': 'Itinéraires',
      'nav.update': 'Mise à jour', 'nav.versions': 'Versions', 'nav.settings': 'Serveur', 'nav.security': 'Sécurité', 'nav.logs': 'Journaux',
      'nav.group.home': 'Proxy domestique', 'nav.group.upd': 'Mises à jour', 'nav.group.set': 'Réglages',
      'g.you': 'Vous', 'g.yours': 'vôtre', 'status.on': 'en ligne', 'status.off': 'hors ligne', 'status.warn': 'instable',
      'status.online': 'actif', 'status.stopped': 'arrêté', 'status.active': 'actif', 'status.dead': 'mort',
      'status.bad': 'mauvais', 'status.slow': 'lent', 'status.noip': 'noip', 'status.ok': 'ok', 'status.final': 'final',
      'status.direct': 'direct', 'status.enabled': 'activé', 'status.disabled': 'désactivé',
      'btn.vpn-off': '🌀 Activer VPN', 'btn.vpn-on': '🌀 VPN actif', 'btn.rotate': '🎲 Changer de clé',
      'btn.copy': '📋 Copier', 'btn.save': 'Enregistrer', 'btn.login': '🔑 Se connecter', 'btn.logout': 'Se déconnecter',
      'k.keys': 'clés : ', 'k.empty': 'aucune clé', 'k.mine': 'personnelle', 'k.github': 'github',
      'k.add-ok': 'Clé ajoutée 🐾', 'k.add-err': 'Échec de l\'ajout', 'k.need-vless': 'Un lien vless:// est requis',
      'k.active-ok': 'active 🐾', 'k.active-err': 'Activation impossible', 'k.clean-ok': 'Clés mortes supprimées 🐾',
      'k.set-active': 'Rendre active',
      'd.empty': 'aucun appareil',
      'c.on': 'activé', 'c.off': 'désactivé', 'c.server': 'serveur', 'c.qr-na': 'QR indisponible', 'c.qr-na-off': 'QR hors ligne indisponible',
      'c.secret-hint': 'Les secrets ne sont visibles que localement. Indiquez le jeton X-Auth s\'il est activé.',
      'ru.empty': 'vérification pas encore effectuée', 'ru.avail': 'disponible', 'ru.unavail': 'indisponible', 'ru.all': 'tous les domaines disponibles ✅',
      'upd.avail': 'disponible', 'upd.cur': 'à jour', 'upd.msg-avail': 'Mise à jour disponible', 'upd.msg-cur': 'Version actuelle installée',
      'upd.checked': 'Vérifié : ', 'upd.err': 'erreur', 'upd.err-hint': 'Echec de la mise a jour - les details sont visibles au responsable',
      'w.mesh-nodes': 'Nœuds mesh :', 'w.mesh-exit': 'sortie via', 'w.hub': 'hub', 'w.mesh-none': 'Mesh non connecté. Invitation dans l\'onglet « Connexion ».', 'w.ru': 'Domaines RU :', 'w.ru-ok': 'disponibles',
      'mesh.connected': 'connecté', 'mesh.not': 'non connecté', 'mesh.member': 'membre', 'mesh.hub': 'hub',
      'mesh.no-nodes': 'aucun nœud — ajoutez le premier', 'mesh.node': 'nœud',
      'routes.empty': 'aucun itinéraire', 'routes.active': 'actif', 'routes.off': 'désactivé',
      'sec.on': 'activé', 'sec.off': 'désactivé', 'sec.access': 'LAN uniquement : ', 'sec.da': 'oui', 'sec.no': 'non', 'sec.blk': 'blocage',
      'sec.rat': 'on', 'sec.rat-off': 'off',
      'log.empty': 'journal vide', 'rec.empty': 'aucune récupération',
      'log.err': 'journal indisponible :',
      'rec.err': 'journal indisponible :',
      't.err': 'Serveur indisponible', 't.err-gen': 'Erreur', 't.action-ok': 'Terminé 🐾',
      'inv.need': 'Collez le code d\'invitation mesh', 'inv.bad': 'l\'invitation ne ressemble pas à aurora://invite — vérifiez le code',
      'inv.add-ok': 'Nœud ajouté au mesh 🕸️', 'inv.add-err': 'Connexion impossible', 'inv.leave-none': 'Aucun nœud à déconnecter',
      'inv.leave-ok': 'Nœuds supprimés, sorti du mesh 🕸️', 'inv.leave-err': 'Erreur de déconnexion', 'inv.regen-ok': 'Invitation renouvelée 🔄',
      'inv.regen-err': 'Échec', 'inv.copy-ok': 'Invitation copiée 🔗', 'inv.empty': 'Invitation pas encore disponible',
      'inv.topology': 'Topologie mise à jour 🕸️',
      'set.saved': 'Réglages enregistrés 🐾', 'set.save-err': 'Erreur d\'enregistrement',
      'sec.need-token': 'Saisissez le jeton', 'sec.accept': 'Jeton accepté, panneau débloqué 🛡️', 'sec.reject': 'Jeton refusé (401)',
      'sec.logout': 'Déconnexion effectuée', 'sec.rotate-ok': 'Clés Reality rotées 🔄', 'sec.rotate-na': 'Rotation indisponible dans cette version',
      'upd.run-ok': 'Vérification lancée (arrière-plan)', 'upd.check-err': 'Erreur de vérification', 'upd.apply-ok': 'Mise à jour lancée ⬆️',
      'upd.apply-err': 'Impossible de lancer', 'upd.admin': 'Le canal de mise à jour se gère dans le panneau d\'administration 🐾',
      'vpn.on': 'VPN activé 🌀', 'vpn.off': 'VPN désactivé', 'vpn.err': 'Erreur', 'rot.ok': 'Clé rotée 🎲', 'rot.err': 'Rotation impossible',
      'pool.refresh': 'Pool mis à jour 🔄', 'pool.check': 'Vérification des clés en arrière-plan 🧪', 'mesh.ping': 'Ping mesh lancé 📡',
      'copy.link-ok': 'Lien copié 📋', 'copy.link-na': 'Lien pas encore disponible', 'ru.done': 'Vérification terminée 🇷🇺',
      'ru.run': 'Vérification lancée', 'ru.failonly': '💀 Problèmes uniquement', 'ru.failonly-on': '💀 Problèmes uniquement ✓',
      'tg.restarted': 'TG-WS redémarré ✈️', 'tg.restart-err': 'Erreur de redémarrage',
      'fmt.kb': 'Ko', 'fmt.mb': 'Mo', 'fmt.gb': 'Go', 'fmt.ul': 'Illimité',
      'fmt.s': ' s', 'fmt.min': ' min', 'fmt.h': ' h', 'fmt.d': ' j',
      'dash.mode': 'Mode', 'dash.ip': 'IP de sortie', 'dash.conns': 'Connexions', 'dash.traffic': 'Trafic ↓ / ↑', 'dash.mesh-nodes': 'Nœuds mesh',
      'upd.details': 'Détails', 'upd.now': 'Mettre à jour', 'w.proxy': 'État du proxy', 'w.check-ru': 'Vérifier',
      'keys.uri-ph': 'vless://… collez votre lien (Reality)', 'keys.add': 'Ajouter clé', 'keys.clean': 'Supprimer les mortes', 'keys.src': 'github + miennes',
      'th.tag': 'Tag', 'th.source': 'Source', 'th.status': 'Statut', 'th.ping': 'Ping', 'th.exit': 'IP de sortie', 'th.sites': 'Sites',
      'dev.head': 'Appareils du réseau', 'th.device': 'Appareil', 'th.conn': 'Conn', 'th.dl': '↓ Téléchargé', 'th.ul': '↑ Envoyé',
      'cx.head': 'Connexion externe', 'cx.hint': 'Lien vless prêt pour votre proxy. Collez-le dans v2rayN / v2rayNG / NekoBox — le trafic passera par ce serveur de n\'importe où.', 'cx.addr': 'Adresse', 'cx.port': 'Port', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'partiel', 'ru.hint': 'Disponibilité des ressources russes directement depuis le serveur (sans VPN). Si le segment fonctionne — les sites RU s\'ouvrent sans proxy.', 'ru.ok': 'Disponible', 'ru.bad': 'Problèmes', 'ru.med': 'Médiane', 'ru.ts': 'Vérifié',
      'ru.check-now': 'Vérifier maintenant', 'th.domain': 'Domaine', 'th.time': 'Temps',
      'tgws.head': 'Proxy WS Telegram', 'tgws.proc': 'Processus', 'tgws.secret': 'Secret', 'tgws.restart': 'Redémarrer TG-WS',
      'tgws.link': 'Lien pour le client',
      'tgws.copy': 'Copier',
      'mj.head': 'Rejoindre le réseau mesh', 'mj.p': 'Votre proxy peut faire partie du réseau mesh privé Aurora. Cela donne accès à des localisations exclusives d\'autres membres, au contournement automatique des blocages et à des routes de secours.',
      'mj.invite-ph': 'Collez le code invite du mesh (ex. : aurora-home-a1b2c3d4)', 'mj.join': 'Connecter', 'mj.st': 'État du mesh', 'mj.name': 'Nom du mesh', 'mj.role': 'Rôle',
      'mj.nodes': 'Nœuds disponibles', 'mj.ping': 'Ping vers le hub', 'mj.enc': 'Chiffrement', 'mj.what': 'Ce que le mesh apporte',
      'mj.leave': 'Quitter le mesh', 'mj.regen': 'Actualiser l\'invite',
      'mt.hint': 'Votre proxy (au centre) et les nœuds d\'autres membres du mesh. Les connexions sont actives si le trafic passe par eux.',
      'mrt.hint': 'Règles de quel trafic sort vers internet via quel nœud. Ordre de haut en bas.', 'th.what': 'Quoi', 'th.via': 'Où', 'th.proto': 'Protocole',
      'th.date': 'Date',
      'upd.apply': 'Mettre à jour maintenant', 'upd.auto': 'Mise à jour auto', 'upd.auto-hint': 'La mise à jour provient des releases GitHub. Le binaire est téléchargé, vérifié, remplacé atomiquement — le proxy redémarre en quelques secondes.',
      'upd.src': 'Source de mise à jour', 'th.param': 'Paramètre', 'upd.repo': 'Dépôt', 'upd.sig': 'Vérification de signature', 'upd.rollback': 'Restauration en cas d\'échec',
      'upd.check-now': 'Vérifier maintenant', 'upd.stable': 'stable — uniquement stables', 'upd.rc': 'rc — candidats de release', 'upd.nightly': 'nightly — builds nocturnes',
      'upd.mode-auto': 'Mise à jour auto activée', 'upd.mode-notify': 'Notifier seulement', 'upd.mode-off': 'Ne pas vérifier',
      'ver.head': 'Historique des versions',
      'set.head': 'Paramètres du serveur', 'set.host': 'Hôte', 'set.port': 'Port Xray', 'set.ver': 'Version', 'set.uptime': 'Uptime',
      'set.common': 'Général', 'set.vis': 'Visibilité des onglets', 'set.show-mesh': 'Activer le réseau mesh', 'set.mesh': 'Mesh', 'set.name-ph': 'Nom du serveur', 'set.meshid-ph': 'ID du mesh', 'set.copy-invite': 'Copier l\'invite',
      'sec.hint': 'Jeton du panneau admin et clés Reality externes. Change la config en direct.', 'sec.panel': 'Panneau', 'sec.tok-ph': 'Jeton admin (Bearer) — requis pour POST /api/*', 'sec.acc-v': 'Accès', 'sec.pbk-ph': 'clé publique', 'sec.rotate': 'Rotation des clés',
      'log.head': 'Journal système', 'log.loading': 'chargement…', 'log.refresh': 'Actualiser', 'log.download': 'Télécharger', 'rclog.head': 'Journal recovery',
      'th.node': 'Nœud', 'th.region': 'Région', 'th.route': 'Itinéraire', 'sec.tok': 'Jeton admin', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery en service : le chat surveille les cles (limite, region, connexions) et bascule tout seul. Chaque bascule est notee ici.', 'sec.tok-hint': 'Le jeton admin est votre mot de passe du panneau. Il est défini au premier démarrage (assistant) et stocké dans data/settings.json ou la variable AURORA_UI_TOKEN. Saisissez-le une fois ici.', 'sec.2fa-on': 'Activer la 2FA', 'sec.2fa-off': 'Désactiver la 2FA',
    'dev.conn': 'Connexions au proxy',
    'nav.conn': 'Connexions',
    'nav.keys-proxy': 'Clés du proxy',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    tr: {
      'check.left': 'Kontrol edildi', 'check.idle': 'henüz kontrol yok', 'ru.regions': 'Segmentler', 'ru.custom-ph': 'Virgülle ayrılmış özel alan adları (isteğe bağlı)',
      'dash.manage': 'Yönetim', 'pool.refresh-btn': 'Anahtarları güncelle', 'pool.check-btn': 'Anahtarları kontrol et', 'mesh.ping-btn': 'Mesh ping',
      'nav.warp': 'WARP', 'warp.head': 'Cloudflare WARP yedek kanalı',       'nav.dash': 'Genel Bakış', 'nav.keys': 'Anahtarlar', 'nav.devices': 'Cihazlar',
      'nav.connect': 'Dış erişim', 'nav.rusegment': 'RU segmenti', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Mesh', 'nav.mesh-join': 'Bağlan', 'nav.mesh-topo': 'Topoloji', 'nav.mesh-routes': 'Rotalar',
      'nav.update': 'Güncelleme', 'nav.versions': 'Sürümler', 'nav.settings': 'Sunucu', 'nav.security': 'Güvenlik', 'nav.logs': 'Günlükler',
      'nav.group.home': 'Ev proxy', 'nav.group.upd': 'Güncellemeler', 'nav.group.set': 'Ayarlar',
      'g.you': 'Siz', 'g.yours': 'sizin', 'status.on': 'çevrimiçi', 'status.off': 'çevrimdışı', 'status.warn': 'dengesiz',
      'status.online': 'çalışıyor', 'status.stopped': 'durdu', 'status.active': 'aktif', 'status.dead': 'ölü',
      'status.bad': 'kötü', 'status.slow': 'yavaş', 'status.noip': 'noip', 'status.ok': 'tamam', 'status.final': 'final',
      'status.direct': 'doğrudan', 'status.enabled': 'açık', 'status.disabled': 'kapalı',
      'btn.vpn-off': '🌀 VPN\'i aç', 'btn.vpn-on': '🌀 VPN açık', 'btn.rotate': '🎲 Anahtarı değiştir',
      'btn.copy': '📋 Kopyala', 'btn.save': 'Kaydet', 'btn.login': '🔑 Giriş', 'btn.logout': 'Çıkış',
      'k.keys': 'anahtar: ', 'k.empty': 'henüz anahtar yok', 'k.mine': 'benim', 'k.github': 'github',
      'k.add-ok': 'Anahtar eklendi 🐾', 'k.add-err': 'Ekleme başarısız', 'k.need-vless': 'vless:// bağlantısı gerekli',
      'k.active-ok': 'aktif 🐾', 'k.active-err': 'Aktifleştirilemedi', 'k.clean-ok': 'Ölü anahtarlar silindi 🐾',
      'k.set-active': 'Aktif yap',
      'd.empty': 'henüz cihaz yok',
      'c.on': 'açık', 'c.off': 'kapalı', 'c.server': 'sunucu', 'c.qr-na': 'QR kullanılamıyor', 'c.qr-na-off': 'QR çevrimdışı kullanılamıyor',
      'c.secret-hint': 'Sırlar yalnızca yerelde görünür. Etkinse panel X-Auth jetonunu girin.',
      'ru.empty': 'kontrol henüz yapılmadı', 'ru.avail': 'erişilebilir', 'ru.unavail': 'erişilemez', 'ru.all': 'tüm alan adları erişilebilir ✅',
      'upd.avail': 'mevcut', 'upd.cur': 'güncel', 'upd.msg-avail': 'Güncelleme mevcut', 'upd.msg-cur': 'Güncel sürüm kurulu',
      'upd.checked': 'Kontrol: ', 'upd.err': 'hata', 'upd.err-hint': 'Guncelleme basarisiz - ayrintilari yonetici gorur',
      'w.mesh-nodes': 'Mesh düğümleri:', 'w.mesh-exit': 'çıkış', 'w.hub': 'hub', 'w.mesh-none': 'Mesh bağlı değil. Davet "Bağlan" sekmesinde.', 'w.ru': 'RU alan adları:', 'w.ru-ok': 'erişilebilir',
      'mesh.connected': 'bağlı', 'mesh.not': 'bağlı değil', 'mesh.member': 'üye', 'mesh.hub': 'hub',
      'mesh.no-nodes': 'düğüm yok — ilkini ekleyin', 'mesh.node': 'düğüm',
      'routes.empty': 'henüz rota yok', 'routes.active': 'aktif', 'routes.off': 'kapalı',
      'sec.on': 'açık', 'sec.off': 'kapalı', 'sec.access': 'Yalnızca LAN: ', 'sec.da': 'evet', 'sec.no': 'hayır', 'sec.blk': 'engelle',
      'sec.rat': 'açık', 'sec.rat-off': 'kapalı',
      'log.empty': 'günlük boş', 'rec.empty': 'kurtarma yok',
      'log.err': 'günlük yok:',
      'rec.err': 'kurtarma günlüğü yok:',
      't.err': 'Sunucu kullanılamıyor', 't.err-gen': 'Hata', 't.action-ok': 'Tamam 🐾',
      'inv.need': 'Mesh davet kodunu yapıştırın', 'inv.bad': 'davet aurora://invite gibi görünmüyor — kodu kontrol edin',
      'inv.add-ok': 'Düğüm mesha eklendi 🕸️', 'inv.add-err': 'Bağlanılamadı', 'inv.leave-none': 'Ayrılacak düğüm yok',
      'inv.leave-ok': 'Düğümler silindi, meshten çıkıldı 🕸️', 'inv.leave-err': 'Ayrılma hatası', 'inv.regen-ok': 'Davet yenilendi 🔄',
      'inv.regen-err': 'Başarısız', 'inv.copy-ok': 'Davet kopyalandı 🔗', 'inv.empty': 'Davet henüz yok',
      'inv.topology': 'Topoloji güncellendi 🕸️',
      'set.saved': 'Ayarlar kaydedildi 🐾', 'set.save-err': 'Kaydetme hatası',
      'sec.need-token': 'Jetonu girin', 'sec.accept': 'Jeton kabul edildi, panel açıldı 🛡️', 'sec.reject': 'Jeton reddedildi (401)',
      'sec.logout': 'Çıkış yapıldı', 'sec.rotate-ok': 'Reality anahtarları değiştirildi 🔄', 'sec.rotate-na': 'Döndürme bu sürümde yok',
      'upd.run-ok': 'Kontrol başlatıldı (arka plan)', 'upd.check-err': 'Kontrol hatası', 'upd.apply-ok': 'Güncelleme başlatıldı ⬆️',
      'upd.apply-err': 'Başlatılamadı', 'upd.admin': 'Güncelleme kanalı yönetim panelinde yönetilir 🐾',
      'vpn.on': 'VPN açıldı 🌀', 'vpn.off': 'VPN kapatıldı', 'vpn.err': 'Hata', 'rot.ok': 'Anahtar değiştirildi 🎲', 'rot.err': 'Değiştirilemedi',
      'pool.refresh': 'Havuz güncellendi 🔄', 'pool.check': 'Anahtar kontrolü arka planda 🧪', 'mesh.ping': 'Mesh ping başlatıldı 📡',
      'copy.link-ok': 'Bağlantı kopyalandı 📋', 'copy.link-na': 'Bağlantı henüz yok', 'ru.done': 'Kontrol bitti 🇷🇺',
      'ru.run': 'Kontrol başlatıldı', 'ru.failonly': '💀 Yalnızca sorunlar', 'ru.failonly-on': '💀 Yalnızca sorunlar ✓',
      'tg.restarted': 'TG-WS yeniden başlatıldı ✈️', 'tg.restart-err': 'Yeniden başlatma hatası',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'Sınırsız',
      'fmt.s': ' sn', 'fmt.min': ' dk', 'fmt.h': ' sa', 'fmt.d': ' g',
      'dash.mode': 'Mod', 'dash.ip': 'Çıkış IP', 'dash.conns': 'Bağlantılar', 'dash.traffic': 'Trafik ↓ / ↑', 'dash.mesh-nodes': 'Mesh düğümü',
      'upd.details': 'Detaylar', 'upd.now': 'Güncelle', 'w.proxy': 'Proxy durumu', 'w.check-ru': 'Kontrol et',
      'keys.uri-ph': 'vless://… linkini yapıştır (Reality)', 'keys.add': 'Kendi anahtarın', 'keys.clean': 'Ölüleri temizle', 'keys.src': 'github + kendi',
      'th.tag': 'Etiket', 'th.source': 'Kaynak', 'th.status': 'Durum', 'th.ping': 'Ping', 'th.exit': 'Çıkış IP', 'th.sites': 'Sites',
      'dev.head': 'Ağdaki cihazlar', 'th.device': 'Cihaz', 'th.conn': 'Conn', 'th.dl': '↓ İndirilen', 'th.ul': '↑ Yüklenen',
      'cx.head': 'Dış bağlantı', 'cx.hint': 'Proxy\'nuz için hazır vless-link. v2rayN / v2rayNG / NekoBox\'a yapıştırın — trafik her yerden bu sunucudan geçer.', 'cx.addr': 'Adres', 'cx.port': 'Port', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'kısmen', 'ru.hint': 'Rus kaynaklarının sunucudan doğrudan (VPN\'siz) erişilebilirliği. Segment çalışıyorsa — RU siteleri proxiesiz açılır.', 'ru.ok': 'Erişilebilir', 'ru.bad': 'Sorunlar', 'ru.med': 'Medyan', 'ru.ts': 'Kontrol edildi',
      'ru.check-now': 'Şimdi kontrol et', 'th.domain': 'Alan adı', 'th.time': 'Süre',
      'tgws.head': 'Telegram WS-proxy', 'tgws.proc': 'İşlem', 'tgws.secret': 'Sır', 'tgws.restart': 'TG-WS\'yi yeniden başlat',
      'tgws.link': 'İstemci bağlantısı',
      'tgws.copy': 'Kopyala',
      'mj.head': 'Mesh ağına bağlan', 'mj.p': 'Proxy\'nuz özel Aurora mesh ağının parçası olabilir. Bu, diğer katılımcıların özel konumlarına erişim, otomatik engel atlatma ve yedek rotalar sağlar.',
      'mj.invite-ph': 'Mesh invite kodunu yapıştır (örn.: aurora-home-a1b2c3d4)', 'mj.join': 'Bağlan', 'mj.st': 'Mesh durumu', 'mj.name': 'Mesh adı', 'mj.role': 'Rol',
      'mj.nodes': 'Erişilebilir düğüm', 'mj.ping': 'Hub pingi', 'mj.enc': 'Şifreleme', 'mj.what': 'Mesh ne sağlar',
      'mj.leave': 'Mesh\'ten ayrıl', 'mj.regen': 'Invite\'i güncelle',
      'mt.hint': 'Proxy\'nuz (merkezde) ve diğer mesh katılımcılarının düğümleri. Trafik onlardan geçiyorsa bağlantılar aktiftir.',
      'mrt.hint': 'Hangi trafiğin hangi düğümden internete çıktığı kuralları. Sıra yukarıdan aşağıya.', 'th.what': 'Ne', 'th.via': 'Nereye', 'th.proto': 'Protokol',
      'th.date': 'Tarih',
      'upd.apply': 'Şimdi güncelle', 'upd.auto': 'Otomatik güncelleme', 'upd.auto-hint': 'Güncelleme GitHub sürümlerinden yapılır. İkili indirilir, doğrulanır, atomik değiştirilir — proxy birkaç saniyede yeniden başlar.',
      'upd.src': 'Güncelleme kaynağı', 'th.param': 'Parametre', 'upd.repo': 'Depo', 'upd.sig': 'İmza kontrolü', 'upd.rollback': 'Hata durumunda geri dönüş',
      'upd.check-now': 'Şimdi kontrol et', 'upd.stable': 'stable — yalnız kararlılar', 'upd.rc': 'rc — sürüm adayları', 'upd.nightly': 'nightly — gece sürümleri',
      'upd.mode-auto': 'Otomatik güncelleme açık', 'upd.mode-notify': 'Yalnız bildir', 'upd.mode-off': 'Kontrol etme',
      'ver.head': 'Sürüm geçmişi',
      'set.head': 'Sunucu parametreleri', 'set.host': 'Host', 'set.port': 'Xray portu', 'set.ver': 'Sürüm', 'set.uptime': 'Çalışma süresi',
      'set.common': 'Genel', 'set.vis': 'Sekme görünürlüğü', 'set.show-mesh': 'Mesh ağını etkinleştir', 'set.mesh': 'Mesh', 'set.name-ph': 'Sunucu adı', 'set.meshid-ph': 'Mesh ID', 'set.copy-invite': 'Invite kopyala',
      'sec.hint': 'Panel admin tokeni ve harici Reality anahtarları. Canlı konfigürasyonu değiştirir.', 'sec.panel': 'Panel', 'sec.tok-ph': 'Admin tokeni (Bearer) — POST /api/* için gerekli', 'sec.acc-v': 'Erişim', 'sec.pbk-ph': 'genel anahtar', 'sec.rotate': 'Anahtar döndür',
      'log.head': 'Sistem günlüğü', 'log.loading': 'yükleniyor…', 'log.refresh': 'Yenile', 'log.download': 'İndir', 'rclog.head': 'Recovery günlüğü',
      'th.node': 'Düğüm', 'th.region': 'Bölge', 'th.route': 'Güzergâh', 'sec.tok': 'Admin tokeni', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery görevde: kedi anahtarları izler (limit, bölge, bağlantı) ve bir anahtar düşerse tüneli kendisi değiştirir. Her değişim burada.', 'sec.tok-hint': 'Yönetici jetonu panel parolanızdır. İlk çalıştırmada (sihirbaz) ayarlanır ve data/settings.json ya da AURORA_UI_TOKEN değişkeninde saklanır. Buraya bir kez girin.', 'sec.2fa-on': '2FA\'yı aç', 'sec.2fa-off': '2FA\'yı kapat',
    'dev.conn': 'Proxy bağlantıları',
    'nav.conn': 'Bağlantılar',
    'nav.keys-proxy': 'Proxy anahtarları',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    pt: {
      'check.left': 'Verificado', 'check.idle': 'sem verificação ainda', 'ru.regions': 'Segmentos', 'ru.custom-ph': 'Domínios personalizados separados por vírgulas (opcional)',
      'dash.manage': 'Gestão', 'pool.refresh-btn': 'Atualizar chaves', 'pool.check-btn': 'Verificar chaves', 'mesh.ping-btn': 'Ping mesh',
      'nav.warp': 'WARP', 'warp.head': 'Canal de reserva Cloudflare WARP',       'nav.dash': 'Painel', 'nav.keys': 'Chaves', 'nav.devices': 'Dispositivos',
      'nav.connect': 'Acesso externo', 'nav.rusegment': 'Segmento RU', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Rede mesh', 'nav.mesh-join': 'Conectar', 'nav.mesh-topo': 'Topologia', 'nav.mesh-routes': 'Rotas',
      'nav.update': 'Atualização', 'nav.versions': 'Versões', 'nav.settings': 'Servidor', 'nav.security': 'Segurança', 'nav.logs': 'Logs',
      'nav.group.home': 'Proxy doméstico', 'nav.group.upd': 'Atualizações', 'nav.group.set': 'Configurações',
      'g.you': 'Você', 'g.yours': 'seu', 'status.on': 'online', 'status.off': 'offline', 'status.warn': 'instável',
      'status.online': 'ativo', 'status.stopped': 'parado', 'status.active': 'ativo', 'status.dead': 'morto',
      'status.bad': 'ruim', 'status.slow': 'lento', 'status.noip': 'noip', 'status.ok': 'ok', 'status.final': 'final',
      'status.direct': 'direto', 'status.enabled': 'habilitado', 'status.disabled': 'desabilitado',
      'btn.vpn-off': '🌀 Ativar VPN', 'btn.vpn-on': '🌀 VPN ativa', 'btn.rotate': '🎲 Trocar chave',
      'btn.copy': '📋 Copiar', 'btn.save': 'Salvar', 'btn.login': '🔑 Entrar', 'btn.logout': 'Sair',
      'k.keys': 'chaves: ', 'k.empty': 'ainda sem chaves', 'k.mine': 'própria', 'k.github': 'github',
      'k.add-ok': 'Chave adicionada 🐾', 'k.add-err': 'Falha ao adicionar', 'k.need-vless': 'É necessário um link vless://',
      'k.active-ok': 'ativa 🐾', 'k.active-err': 'Não foi possível ativar', 'k.clean-ok': 'Chaves mortas removidas 🐾',
      'k.set-active': 'Tornar ativa',
      'd.empty': 'ainda sem dispositivos',
      'c.on': 'habilitado', 'c.off': 'desabilitado', 'c.server': 'servidor', 'c.qr-na': 'QR indisponível', 'c.qr-na-off': 'QR off-line indisponível',
      'c.secret-hint': 'Os segredos só são visíveis localmente. Informe o token X-Auth do painel, se ativado.',
      'ru.empty': 'verificação ainda não feita', 'ru.avail': 'disponível', 'ru.unavail': 'indisponível', 'ru.all': 'todos os domínios disponíveis ✅',
      'upd.avail': 'disponível', 'upd.cur': 'atual', 'upd.msg-avail': 'Atualização disponível', 'upd.msg-cur': 'Versão atual instalada',
      'upd.checked': 'Verificado: ', 'upd.err': 'erro', 'upd.err-hint': 'Atualizacao falhou - os detalhes sao visiveis ao administrador',
      'w.mesh-nodes': 'Nós de mesh:', 'w.mesh-exit': 'saída por', 'w.hub': 'hub', 'w.mesh-none': 'Mesh não conectado. Convite na aba «Conectar».', 'w.ru': 'Domínios RU:', 'w.ru-ok': 'disponíveis',
      'mesh.connected': 'conectado', 'mesh.not': 'não conectado', 'mesh.member': 'membro', 'mesh.hub': 'hub',
      'mesh.no-nodes': 'sem nós — adicione o primeiro', 'mesh.node': 'nó',
      'routes.empty': 'ainda sem rotas', 'routes.active': 'ativo', 'routes.off': 'desligado',
      'sec.on': 'habilitado', 'sec.off': 'desabilitado', 'sec.access': 'Somente LAN: ', 'sec.da': 'sim', 'sec.no': 'não', 'sec.blk': 'bloquear',
      'sec.rat': 'on', 'sec.rat-off': 'off',
      'log.empty': 'log vazio', 'rec.empty': 'sem recuperações',
      'log.err': 'log indisponível:',
      'rec.err': 'journal indisponível:',
      't.err': 'Servidor indisponível', 't.err-gen': 'Erro', 't.action-ok': 'Pronto 🐾',
      'inv.need': 'Cole o código de convite do mesh', 'inv.bad': 'convite não parece aurora://invite — verifique o código',
      'inv.add-ok': 'Nó adicionado ao mesh 🕸️', 'inv.add-err': 'Não foi possível conectar', 'inv.leave-none': 'Nenhum nó para desconectar',
      'inv.leave-ok': 'Nós removidos, saiu do mesh 🕸️', 'inv.leave-err': 'Erro de desconexão', 'inv.regen-ok': 'Convite renovado 🔄',
      'inv.regen-err': 'Falhou', 'inv.copy-ok': 'Convite copiado 🔗', 'inv.empty': 'Convite ainda indisponível',
      'inv.topology': 'Topologia atualizada 🕸️',
      'set.saved': 'Configurações salvas 🐾', 'set.save-err': 'Erro ao salvar',
      'sec.need-token': 'Digite o token', 'sec.accept': 'Token aceito, painel desbloqueado 🛡️', 'sec.reject': 'Token rejeitado (401)',
      'sec.logout': 'Sessão encerrada', 'sec.rotate-ok': 'Chaves Reality rotacionadas 🔄', 'sec.rotate-na': 'Rotação indisponível nesta versão',
      'upd.run-ok': 'Verificação iniciada (fundo)', 'upd.check-err': 'Erro de verificação', 'upd.apply-ok': 'Atualização iniciada ⬆️',
      'upd.apply-err': 'Não foi possível iniciar', 'upd.admin': 'O canal de atualização é gerido no painel de administração 🐾',
      'vpn.on': 'VPN ativada 🌀', 'vpn.off': 'VPN desativada', 'vpn.err': 'Erro', 'rot.ok': 'Chave rotacionada 🎲', 'rot.err': 'Não foi possível rotacionar',
      'pool.refresh': 'Pool atualizado 🔄', 'pool.check': 'Verificação de chaves em segundo plano 🧪', 'mesh.ping': 'Ping de mesh iniciado 📡',
      'copy.link-ok': 'Link copiado 📋', 'copy.link-na': 'Link ainda indisponível', 'ru.done': 'Verificação concluída 🇷🇺',
      'ru.run': 'Verificação iniciada', 'ru.failonly': '💀 Somente problemas', 'ru.failonly-on': '💀 Somente problemas ✓',
      'tg.restarted': 'TG-WS reiniciado ✈️', 'tg.restart-err': 'Erro de reinicialização',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'Ilimitado',
      'fmt.s': ' s', 'fmt.min': ' min', 'fmt.h': ' h', 'fmt.d': ' d',
      'dash.mode': 'Modo', 'dash.ip': 'IP de saída', 'dash.conns': 'Conexões', 'dash.traffic': 'Tráfego ↓ / ↑', 'dash.mesh-nodes': 'Nós mesh',
      'upd.details': 'Detalhes', 'upd.now': 'Atualizar', 'w.proxy': 'Estado do proxy', 'w.check-ru': 'Verificar',
      'keys.uri-ph': 'vless://… cole seu link (Reality)', 'keys.add': 'Adicionar chave', 'keys.clean': 'Limpar mortas', 'keys.src': 'github + minhas',
      'th.tag': 'Tag', 'th.source': 'Origem', 'th.status': 'Status', 'th.ping': 'Ping', 'th.exit': 'IP de saída', 'th.sites': 'Sites',
      'dev.head': 'Dispositivos na rede', 'th.device': 'Dispositivo', 'th.conn': 'Conn', 'th.dl': '↓ Baixado', 'th.ul': '↑ Enviado',
      'cx.head': 'Conexão externa', 'cx.hint': 'Link vless pronto para o seu proxy. Cole no v2rayN / v2rayNG / NekoBox — o tráfego passará por este servidor de qualquer lugar.', 'cx.addr': 'Endereço', 'cx.port': 'Porta', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'parcial', 'ru.hint': 'Disponibilidade de recursos russos diretamente do servidor (sem VPN). Se o segmento funciona — os sites RU abrem sem proxy.', 'ru.ok': 'Disponível', 'ru.bad': 'Problemas', 'ru.med': 'Mediana', 'ru.ts': 'Verificado',
      'ru.check-now': 'Verificar agora', 'th.domain': 'Domínio', 'th.time': 'Tempo',
      'tgws.head': 'Proxy WS do Telegram', 'tgws.proc': 'Processo', 'tgws.secret': 'Segredo', 'tgws.restart': 'Reiniciar TG-WS',
      'tgws.link': 'Ligação para o cliente',
      'tgws.copy': 'Copiar',
      'mj.head': 'Entrar na rede mesh', 'mj.p': 'Seu proxy pode fazer parte da rede mesh privada Aurora. Isso dá acesso a localizações exclusivas de outros membros, desvio automático de bloqueios e rotas de reserva.',
      'mj.invite-ph': 'Cole o código invite do mesh (ex.: aurora-home-a1b2c3d4)', 'mj.join': 'Conectar', 'mj.st': 'Estado do mesh', 'mj.name': 'Nome do mesh', 'mj.role': 'Papel',
      'mj.nodes': 'Nós disponíveis', 'mj.ping': 'Ping ao hub', 'mj.enc': 'Criptografia', 'mj.what': 'O que o mesh dá',
      'mj.leave': 'Sair do mesh', 'mj.regen': 'Atualizar invite',
      'mt.hint': 'Seu proxy (no centro) e os nós de outros membros do mesh. As conexões estão ativas se o tráfego passa por eles.',
      'mrt.hint': 'Regras de qual tráfego sai para a internet via qual nó. Ordem de cima para baixo.', 'th.what': 'O quê', 'th.via': 'Onde', 'th.proto': 'Protocolo',
      'th.date': 'Data',
      'upd.apply': 'Atualizar agora', 'upd.auto': 'Auto-atualização', 'upd.auto-hint': 'A atualização vem dos releases do GitHub. O binário é baixado, verificado, substituído atomicamente — o proxy reinicia em alguns segundos.',
      'upd.src': 'Origem da atualização', 'th.param': 'Parâmetro', 'upd.repo': 'Repositório', 'upd.sig': 'Verificação de assinatura', 'upd.rollback': 'Reversão em falha',
      'upd.check-now': 'Verificar agora', 'upd.stable': 'stable — apenas estáveis', 'upd.rc': 'rc — candidatos a release', 'upd.nightly': 'nightly — builds noturnos',
      'upd.mode-auto': 'Auto-atualização ativada', 'upd.mode-notify': 'Apenas notificar', 'upd.mode-off': 'Não verificar',
      'ver.head': 'Histórico de versões',
      'set.head': 'Parâmetros do servidor', 'set.host': 'Host', 'set.port': 'Porta Xray', 'set.ver': 'Versão', 'set.uptime': 'Uptime',
      'set.common': 'Geral', 'set.vis': 'Visibilidade das abas', 'set.show-mesh': 'Ativar rede mesh', 'set.mesh': 'Mesh', 'set.name-ph': 'Nome do servidor', 'set.meshid-ph': 'ID do mesh', 'set.copy-invite': 'Copiar invite',
      'sec.hint': 'Token do painel admin e chaves Reality externas. Muda a config ao vivo.', 'sec.panel': 'Painel', 'sec.tok-ph': 'Token admin (Bearer) — necessário para POST /api/*', 'sec.acc-v': 'Acesso', 'sec.pbk-ph': 'chave pública', 'sec.rotate': 'Rotacionar chaves',
      'log.head': 'Log do sistema', 'log.loading': 'carregando…', 'log.refresh': 'Atualizar', 'log.download': 'Baixar', 'rclog.head': 'Diário do recovery',
      'th.node': 'Nó', 'th.region': 'Região', 'th.route': 'Rota', 'sec.tok': 'Token admin', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery em serviço: o gato vigia as chaves (limite, região, conexões) e troca o túnel sozinho. Cada troca fica registrada aqui.', 'sec.tok-hint': 'O token de admin é a senha do painel. É definido na primeira execução (assistente) e guardado em data/settings.json ou na variável AURORA_UI_TOKEN. Digite-o aqui uma vez.', 'sec.2fa-on': 'Ativar 2FA', 'sec.2fa-off': 'Desativar 2FA',
    'dev.conn': 'Conexões do proxy',
    'nav.conn': 'Conexões',
    'nav.keys-proxy': 'Chaves do proxy',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    zh: {
      'check.left': '已检查', 'check.idle': '尚未检查', 'ru.regions': '分段', 'ru.custom-ph': '自定义域名，逗号分隔（可选）',
      'dash.manage': '管理', 'pool.refresh-btn': '更新密钥', 'pool.check-btn': '检查密钥', 'mesh.ping-btn': '网格ping',
      'nav.warp': 'WARP', 'warp.head': 'Cloudflare WARP 备用通道',       'nav.dash': '概览', 'nav.keys': '密钥', 'nav.devices': '设备',
      'nav.connect': '外部访问', 'nav.rusegment': 'RU 段', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'Mesh 网络', 'nav.mesh-join': '连接', 'nav.mesh-topo': '拓扑', 'nav.mesh-routes': '路由',
      'nav.update': '更新', 'nav.versions': '版本', 'nav.settings': '服务器', 'nav.security': '安全', 'nav.logs': '日志',
      'nav.group.home': '家用代理', 'nav.group.upd': '更新', 'nav.group.set': '设置',
      'g.you': '您', 'g.yours': '您的', 'status.on': '在线', 'status.off': '离线', 'status.warn': '不稳定',
      'status.online': '运行中', 'status.stopped': '已停止', 'status.active': '活动', 'status.dead': '已失效',
      'status.bad': '差', 'status.slow': '慢', 'status.noip': '无IP', 'status.ok': '正常', 'status.final': '最终',
      'status.direct': '直连', 'status.enabled': '已启用', 'status.disabled': '已禁用',
      'btn.vpn-off': '🌀 开启VPN', 'btn.vpn-on': '🌀 VPN开启', 'btn.rotate': '🎲 更换密钥',
      'btn.copy': '📋 复制', 'btn.save': '保存', 'btn.login': '🔑 登录', 'btn.logout': '退出',
      'k.keys': '密钥：', 'k.empty': '暂无密钥', 'k.mine': '自有', 'k.github': 'github',
      'k.add-ok': '密钥已添加 🐾', 'k.add-err': '添加失败', 'k.need-vless': '需要 vless:// 链接',
      'k.active-ok': '活动 🐾', 'k.active-err': '无法激活', 'k.clean-ok': '已删除失效密钥 🐾',
      'k.set-active': '设为活动',
      'd.empty': '暂无设备',
      'c.on': '已启用', 'c.off': '已禁用', 'c.server': '服务器', 'c.qr-na': '二维码不可用', 'c.qr-na-off': '离线二维码不可用',
      'c.secret-hint': '密钥仅本地可见。已启用面板 X-Auth 令牌时请输入。',
      'ru.empty': '尚未检查', 'ru.avail': '可用', 'ru.unavail': '不可用', 'ru.all': '所有域名均可访问 ✅',
      'upd.avail': '可用', 'upd.cur': '最新', 'upd.msg-avail': '有可用更新', 'upd.msg-cur': '已安装最新版本',
      'upd.checked': '已检查：', 'upd.err': '错误', 'upd.err-hint': '更新失败 - 详情仅管理员可见',
      'w.mesh-nodes': 'Mesh节点：', 'w.mesh-exit': '出口', 'w.hub': '集线器', 'w.mesh-none': 'Mesh 未连接。邀请在「连接」选项卡中。', 'w.ru': 'RU 域名：', 'w.ru-ok': '可用',
      'mesh.connected': '已连接', 'mesh.not': '未连接', 'mesh.member': '成员', 'mesh.hub': '集线器',
      'mesh.no-nodes': '没有节点 — 请添加第一个', 'mesh.node': '节点',
      'routes.empty': '暂无路由', 'routes.active': '活动', 'routes.off': '关闭',
      'sec.on': '已启用', 'sec.off': '已禁用', 'sec.access': '仅局域网：', 'sec.da': '是', 'sec.no': '否', 'sec.blk': '阻止',
      'sec.rat': '开', 'sec.rat-off': '关',
      'log.empty': '日志为空', 'rec.empty': '无恢复记录',
      'log.err': '日志不可用：',
      'rec.err': '日志不可用：',
      't.err': '服务器不可用', 't.err-gen': '错误', 't.action-ok': '完成 🐾',
      'inv.need': '粘贴 mesh 邀请码', 'inv.bad': '邀请不像 aurora://invite — 请检查代码',
      'inv.add-ok': '节点已加入 mesh 🕸️', 'inv.add-err': '连接失败', 'inv.leave-none': '没有要断开的节点',
      'inv.leave-ok': '节点已移除，已退出 mesh 🕸️', 'inv.leave-err': '断开错误', 'inv.regen-ok': '邀请已更新 🔄',
      'inv.regen-err': '失败', 'inv.copy-ok': '邀请已复制 🔗', 'inv.empty': '邀请尚不可用',
      'inv.topology': '拓扑已更新 🕸️',
      'set.saved': '设置已保存 🐾', 'set.save-err': '保存错误',
      'sec.need-token': '输入令牌', 'sec.accept': '令牌已接受，面板已解锁 🛡️', 'sec.reject': '令牌被拒绝 (401)',
      'sec.logout': '已退出', 'sec.rotate-ok': 'Reality 密钥已轮换 🔄', 'sec.rotate-na': '此版本不支持轮换',
      'upd.run-ok': '已开始检查（后台）', 'upd.check-err': '检查错误', 'upd.apply-ok': '更新已启动 ⬆️',
      'upd.apply-err': '无法启动', 'upd.admin': '更新渠道在管理面板中管理 🐾',
      'vpn.on': 'VPN已开启 🌀', 'vpn.off': 'VPN已关闭', 'vpn.err': '错误', 'rot.ok': '密钥已轮换 🎲', 'rot.err': '轮换失败',
      'pool.refresh': '密钥池已更新 🔄', 'pool.check': '后台密钥检查已启动 🧪', 'mesh.ping': 'Mesh 节点已发起 📡',
      'copy.link-ok': '链接已复制 📋', 'copy.link-na': '链接尚不可用', 'ru.done': '检查完成 🇷🇺',
      'ru.run': '检查已启动', 'ru.failonly': '💀 仅问题', 'ru.failonly-on': '💀 仅问题 ✓',
      'tg.restarted': 'TG-WS 已重启 ✈️', 'tg.restart-err': '重启错误',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': '无限',
      'fmt.s': ' 秒', 'fmt.min': ' 分钟', 'fmt.h': ' 小时', 'fmt.d': ' 天',
      'dash.mode': '模式', 'dash.ip': '出口 IP', 'dash.conns': '连接数', 'dash.traffic': '流量 ↓ / ↑', 'dash.mesh-nodes': 'Mesh 节点',
      'upd.details': '详情', 'upd.now': '更新', 'w.proxy': '代理状态', 'w.check-ru': '检查',
      'keys.uri-ph': 'vless://… 粘贴你的链接（Reality）', 'keys.add': '添加密钥', 'keys.clean': '清除失效', 'keys.src': 'github + 自有',
      'th.tag': '标签', 'th.source': '来源', 'th.status': '状态', 'th.ping': 'Ping', 'th.exit': '出口 IP', 'th.sites': 'Sites',
      'dev.head': '网络中的设备', 'th.device': '设备', 'th.conn': '连接', 'th.dl': '↓ 下载', 'th.ul': '↑ 上传',
      'cx.head': '外部连接', 'cx.hint': '现成的 vless 链接。粘贴到 v2rayN / v2rayNG / NekoBox — 流量将从任何地方经过这台服务器。', 'cx.addr': '地址', 'cx.port': '端口', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': '部分', 'ru.hint': '从服务器直连访问俄罗斯资源（不带 VPN）。如果网段正常 — RU 网站无需代理即可打开。', 'ru.ok': '可用', 'ru.bad': '问题', 'ru.med': '中位数', 'ru.ts': '已检查',
      'ru.check-now': '立即检查', 'th.domain': '域名', 'th.time': '时间',
      'tgws.head': 'Telegram WS 代理', 'tgws.proc': '进程', 'tgws.secret': '密钥', 'tgws.restart': '重启 TG-WS',
      'tgws.link': '客户端链接',
      'tgws.copy': '复制',
      'mj.head': '加入 Mesh 网络', 'mj.p': '你的代理可以成为私有 Aurora Mesh 网络的一部分。这提供其他成员专属位置、自动绕过封锁和备用路由。',
      'mj.invite-ph': '粘贴 Mesh 邀请码（例如：aurora-home-a1b2c3d4）', 'mj.join': '连接', 'mj.st': 'Mesh 状态', 'mj.name': 'Mesh 名称', 'mj.role': '角色',
      'mj.nodes': '可用节点', 'mj.ping': '到中心的延迟', 'mj.enc': '加密', 'mj.what': 'Mesh 带来什么',
      'mj.leave': '退出 Mesh', 'mj.regen': '更新邀请',
      'mt.hint': '你的代理（中心）和 Mesh 其他成员的节点。如果流量经过它们，连接就是活动的。',
      'mrt.hint': '哪些流量通过哪个节点出网的规则。从上到下的顺序。', 'th.what': '什么', 'th.via': '去向', 'th.proto': '协议',
      'th.date': '日期',
      'upd.apply': '立即更新', 'upd.auto': '自动更新', 'upd.auto-hint': '更新来自 GitHub 发布版。二进制下载、验证、原子替换 — 代理几秒后重启。',
      'upd.src': '更新来源', 'th.param': '参数', 'upd.repo': '仓库', 'upd.sig': '签名验证', 'upd.rollback': '失败时回滚',
      'upd.check-now': '立即检查', 'upd.stable': 'stable — 仅稳定版', 'upd.rc': 'rc — 候选版本', 'upd.nightly': 'nightly — 夜间构建',
      'upd.mode-auto': '自动更新已开启', 'upd.mode-notify': '仅通知', 'upd.mode-off': '不检查',
      'ver.head': '版本历史',
      'set.head': '服务器参数', 'set.host': '主机', 'set.port': 'Xray 端口', 'set.ver': '版本', 'set.uptime': '运行时间',
      'set.common': '通用', 'set.vis': '标签可见性', 'set.show-mesh': '启用 Mesh 网络', 'set.mesh': 'Mesh', 'set.name-ph': '服务器名称', 'set.meshid-ph': 'Mesh ID', 'set.copy-invite': '复制邀请',
      'sec.hint': '面板管理员令牌和外部 Reality 密钥。修改会作用于实时配置。', 'sec.panel': '面板', 'sec.tok-ph': '管理员令牌（Bearer）— POST /api/* 需要', 'sec.acc-v': '访问', 'sec.pbk-ph': '公钥', 'sec.rotate': '轮换密钥',
      'log.head': '系统日志', 'log.loading': '加载中…', 'log.refresh': '刷新', 'log.download': '下载', 'rclog.head': '恢复日志',
      'th.node': '节点', 'th.region': '地区', 'th.route': '路由', 'sec.tok': '管理员令牌', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery 值班中：猫咪自己盯钥匙（限额、地区、连接），钥匙掉线会自动切换线路。每次切换都会记录在这里。', 'sec.tok-hint': '管理员令牌就是面板密码：首次启动向导中设置，保存在 data/settings.json 或环境变量 AURORA_UI_TOKEN。在此输入一次即可。', 'sec.2fa-on': '开启 2FA', 'sec.2fa-off': '关闭 2FA',
    'dev.conn': '代理连接',
    'nav.conn': '连接',
    'nav.keys-proxy': '代理密钥',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    ar: {
      'check.left': 'تم التحقق', 'check.idle': 'لم يتم الفحص بعد', 'ru.regions': 'القطاعات', 'ru.custom-ph': 'نطاقات مخصصة مفصولة بفواصل (اختياري)',
      'dash.manage': 'إدارة', 'pool.refresh-btn': 'تحديث المفاتيح', 'pool.check-btn': 'فحص المفاتيح', 'mesh.ping-btn': 'بنج الشبكة',
      'nav.warp': 'WARP', 'warp.head': 'قناة Cloudflare WARP الاحتياطية',       'nav.dash': 'لوحة التحكم', 'nav.keys': 'المفاتيح', 'nav.devices': 'الأجهزة',
      'nav.connect': 'الوصول الخارجي', 'nav.rusegment': 'قطاع RU', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'شبكة ميش', 'nav.mesh-join': 'الاتصال', 'nav.mesh-topo': 'الطوبولوجيا', 'nav.mesh-routes': 'المسارات',
      'nav.update': 'التحديث', 'nav.versions': 'الإصدارات', 'nav.settings': 'الخادم', 'nav.security': 'الأمان', 'nav.logs': 'السجلات',
      'nav.group.home': 'بروكسي المنزلي', 'nav.group.upd': 'التحديثات', 'nav.group.set': 'الإعدادات',
      'g.you': 'أنت', 'g.yours': 'الخاص بك', 'status.on': 'متصل', 'status.off': 'غير متصل', 'status.warn': 'غير مستقر',
      'status.online': 'يعمل', 'status.stopped': 'متوقف', 'status.active': 'نشط', 'status.dead': 'ميت',
      'status.bad': 'سيء', 'status.slow': 'بطيء', 'status.noip': 'noip', 'status.ok': 'موافق', 'status.final': 'نهائي',
      'status.direct': 'مباشر', 'status.enabled': 'مفعّل', 'status.disabled': 'معطّل',
      'btn.vpn-off': '🌀 تفعيل VPN', 'btn.vpn-on': '🌀 VPN مفعل', 'btn.rotate': '🎲 تبديل المفتاح',
      'btn.copy': '📋 نسخ', 'btn.save': 'حفظ', 'btn.login': '🔑 دخول', 'btn.logout': 'خروج',
      'k.keys': 'المفاتيح: ', 'k.empty': 'لا توجد مفاتيح بعد', 'k.mine': 'خاصة', 'k.github': 'github',
      'k.add-ok': 'تمت إضافة المفتاح 🐾', 'k.add-err': 'فشل الإضافة', 'k.need-vless': 'مطلوب رابط vless://',
      'k.active-ok': 'نشط 🐾', 'k.active-err': 'تعذر التفعيل', 'k.clean-ok': 'تم حذف المفاتيح الميتة 🐾',
      'k.set-active': 'جعله نشطًا',
      'd.empty': 'لا توجد أجهزة بعد',
      'c.on': 'مفعّل', 'c.off': 'معطّل', 'c.server': 'الخادم', 'c.qr-na': 'QR غير متاح', 'c.qr-na-off': 'QR غير متاح دون اتصال',
      'c.secret-hint': 'الأسرار مرئية محليًا فقط. أدخل رمز X-Auth للوحة إذا كان مفعّلاً.',
      'ru.empty': 'لم يتم الفحص بعد', 'ru.avail': 'متاح', 'ru.unavail': 'غير متاح', 'ru.all': 'جميع النطاقات متاحة ✅',
      'upd.avail': 'متاح', 'upd.cur': 'محدّث', 'upd.msg-avail': 'تحديث متاح', 'upd.msg-cur': 'تم تثبيت الإصدار الحالي',
      'upd.checked': 'تم الفحص: ', 'upd.err': 'خطأ', 'upd.err-hint': 'فشل التحديث - التفاصيل مرئية للمسؤول',
      'w.mesh-nodes': 'عقد الشبكة:', 'w.mesh-exit': 'الخروج عبر', 'w.hub': 'المحور', 'w.mesh-none': 'الشبكة غير متصلة. الدعوة في تبويب «الاتصال».', 'w.ru': 'نطاقات RU:', 'w.ru-ok': 'متاحة',
      'mesh.connected': 'متصل', 'mesh.not': 'غير متصل', 'mesh.member': 'عضو', 'mesh.hub': 'محور',
      'mesh.no-nodes': 'لا توجد عقد — أضف الأولى', 'mesh.node': 'عقدة',
      'routes.empty': 'لا توجد مسارات بعد', 'routes.active': 'نشط', 'routes.off': 'معطل',
      'sec.on': 'مفعّل', 'sec.off': 'معطّل', 'sec.access': 'LAN فقط: ', 'sec.da': 'نعم', 'sec.no': 'لا', 'sec.blk': 'حظر',
      'sec.rat': 'تفعيل', 'sec.rat-off': 'تعطيل',
      'log.empty': 'السجل فارغ', 'rec.empty': 'لا توجد عمليات استعادة',
      'log.err': 'السجل غير متاح:',
      'rec.err': 'السجل غير متاح:',
      't.err': 'الخادم غير متاح', 't.err-gen': 'خطأ', 't.action-ok': 'تم 🐾',
      'inv.need': 'الصق رمز دعوة الشبكة', 'inv.bad': 'الدعوة لا تشبه aurora://invite — تحقق من الرمز',
      'inv.add-ok': 'تمت إضافة العقدة إلى الشبكة 🕸️', 'inv.add-err': 'تعذر الاتصال', 'inv.leave-none': 'لا توجد عقد لفصلها',
      'inv.leave-ok': 'تمت إزالة العقد، خرجت من الشبكة 🕸️', 'inv.leave-err': 'خطأ في الفصل', 'inv.regen-ok': 'تم تجديد الدعوة 🔄',
      'inv.regen-err': 'فشل', 'inv.copy-ok': 'تم نسخ الدعوة 🔗', 'inv.empty': 'الدعوة غير متاحة بعد',
      'inv.topology': 'تم تحديث الطوبولوجيا 🕸️',
      'set.saved': 'تم حفظ الإعدادات 🐾', 'set.save-err': 'خطأ في الحفظ',
      'sec.need-token': 'أدخل الرمز', 'sec.accept': 'تم قبول الرمز، فُتحت اللوحة 🛡️', 'sec.reject': 'تم رفض الرمز (401)',
      'sec.logout': 'تم تسجيل الخروج', 'sec.rotate-ok': 'تم تدوير مفاتيح Reality 🔄', 'sec.rotate-na': 'التدوير غير متاح في هذا الإصدار',
      'upd.run-ok': 'بدأ الفحص (في الخلفية)', 'upd.check-err': 'خطأ في الفحص', 'upd.apply-ok': 'بدأ التحديث ⬆️',
      'upd.apply-err': 'تعذر البدء', 'upd.admin': 'قناة التحديث تدار في لوحة الإدارة 🐾',
      'vpn.on': 'تم تفعيل VPN 🌀', 'vpn.off': 'تم إيقاف VPN', 'vpn.err': 'خطأ', 'rot.ok': 'تم تدوير المفتاح 🎲', 'rot.err': 'تعذر التدوير',
      'pool.refresh': 'تم تحديث المجموعة 🔄', 'pool.check': 'فحص المفاتيح في الخلفية 🧪', 'mesh.ping': 'بدأ فحص الشبكة 📡',
      'copy.link-ok': 'تم نسخ الرابط 📋', 'copy.link-na': 'الرابط غير متاح بعد', 'ru.done': 'اكتمل الفحص 🇷🇺',
      'ru.run': 'بدأ الفحص', 'ru.failonly': '💀 المشاكل فقط', 'ru.failonly-on': '💀 المشاكل فقط ✓',
      'tg.restarted': 'تمت إعادة تشغيل TG-WS ✈️', 'tg.restart-err': 'خطأ في إعادة التشغيل',
      'fmt.kb': 'كيلوبايت', 'fmt.mb': 'ميجابايت', 'fmt.gb': 'гигабайт', 'fmt.ul': 'غير محدود',
      'fmt.s': ' ث', 'fmt.min': ' د', 'fmt.h': ' س', 'fmt.d': ' يوم',
      'dash.mode': 'الوضع', 'dash.ip': 'IP الخروج', 'dash.conns': 'الاتصالات', 'dash.traffic': 'الحركة ↓ / ↑', 'dash.mesh-nodes': 'عقد الشبكة',
      'upd.details': 'التفاصيل', 'upd.now': 'تحديث', 'w.proxy': 'حالة البروكسي', 'w.check-ru': 'تحقق',
      'keys.uri-ph': 'vless://… الصق رابطك (Reality)', 'keys.add': 'إضافة مفتاح', 'keys.clean': 'إزالة الميتة', 'keys.src': 'github + الخاصة',
      'th.tag': 'الوسم', 'th.source': 'المصدر', 'th.status': 'الحالة', 'th.ping': 'بينغ', 'th.exit': 'IP الخروج', 'th.sites': 'Sites',
      'dev.head': 'الأجهزة في الشبكة', 'th.device': 'الجهاز', 'th.conn': 'الاتصال', 'th.dl': '↓ تم التنزيل', 'th.ul': '↑ تم الرفع',
      'cx.head': 'اتصال خارجي', 'cx.hint': 'رابط vless جاهز لبروكسيك. الصقه في v2rayN / v2rayNG / NekoBox — ستمر الحركة عبر هذا الخادم من أي مكان.', 'cx.addr': 'العنوان', 'cx.port': 'المنفذ', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'جزئي', 'ru.hint': 'توفر الموارد الروسية مباشرة من الخادم (بدون VPN). إذا كان القطاع يعمل — تفتح مواقع RU بدون بروكسي.', 'ru.ok': 'متاح', 'ru.bad': 'مشاكل', 'ru.med': 'الوسيط', 'ru.ts': 'تم التحقق',
      'ru.check-now': 'تحقق الآن', 'th.domain': 'النطاق', 'th.time': 'الوقت',
      'tgws.head': 'بروكسي WS لتليجرام', 'tgws.proc': 'العملية', 'tgws.secret': 'السر', 'tgws.restart': 'إعادة تشغيل TG-WS',
      'tgws.link': 'رابط العميل',
      'tgws.copy': 'نسخ',
      'mj.head': 'الانضمام لشبكة mesh', 'mj.p': 'يمكن لبروكسيك أن يكون جزءاً من شبكة Aurora mesh الخاصة. يمنح ذلك الوصول إلى مواقع حصرية لأعضاء آخرين، وتجاوز الحجب تلقائياً وطرق احتياطية.',
      'mj.invite-ph': 'الصق رمز دعوة mesh (مثال: aurora-home-a1b2c3d4)', 'mj.join': 'اتصال', 'mj.st': 'حالة mesh', 'mj.name': 'اسم mesh', 'mj.role': 'الدور',
      'mj.nodes': 'العقد المتاحة', 'mj.ping': 'البنغ إلى المحور', 'mj.enc': 'التشفير', 'mj.what': 'ماذا يقدم mesh',
      'mj.leave': 'مغادرة mesh', 'mj.regen': 'تحديث الدعوة',
      'mt.hint': 'بروكسيك (في المركز) وعقد أعضاء mesh الآخرين. الاتصالات نشطة إذا مرت الحركة عبرها.',
      'mrt.hint': 'قواعد أي حركة تخرج للإنترنت عبر أي عقدة. الترتيب من الأعلى للأسفل.', 'th.what': 'ماذا', 'th.via': 'إلى أين', 'th.proto': 'البروتوكول',
      'th.date': 'التاريخ',
      'upd.apply': 'تحديث الآن', 'upd.auto': 'تحديث تلقائي', 'upd.auto-hint': 'يتم التحديث من إصدارات GitHub. يُنزل الملف، يُتحقق منه، يُستبدل ذرياً — يعاد تشغيل البروكسي خلال ثوانٍ.',
      'upd.src': 'مصدر التحديث', 'th.param': 'المعامل', 'upd.repo': 'المستودع', 'upd.sig': 'التحقق من التوقيع', 'upd.rollback': 'تراجع عند الفشل',
      'upd.check-now': 'تحقق الآن', 'upd.stable': 'stable — المستقرة فقط', 'upd.rc': 'rc — مرشحو الإصدار', 'upd.nightly': 'nightly — بنى ليلية',
      'upd.mode-auto': 'التحديث التلقائي مفعل', 'upd.mode-notify': 'إشعار فقط', 'upd.mode-off': 'لا تتحقق',
      'ver.head': 'سجل الإصدارات',
      'set.head': 'معاملات الخادم', 'set.host': 'المضيف', 'set.port': 'منفذ Xray', 'set.ver': 'الإصدار', 'set.uptime': 'مدة التشغيل',
      'set.common': 'عام', 'set.vis': 'رؤية الألسنة', 'set.show-mesh': 'تفعيل شبكة mesh', 'set.mesh': 'Mesh', 'set.name-ph': 'اسم الخادم', 'set.meshid-ph': 'معرّف mesh', 'set.copy-invite': 'نسخ الدعوة',
      'sec.hint': 'رمز لوحة الإدارة ومفاتيح Reality الخارجية. يغيّر الإعداد الحي.', 'sec.panel': 'اللوحة', 'sec.tok-ph': 'رمز المسؤول (Bearer) — مطلوب لـ POST /api/*', 'sec.acc-v': 'الوصول', 'sec.pbk-ph': 'المفتاح العام', 'sec.rotate': 'تدوير المفاتيح',
      'log.head': 'سجل النظام', 'log.loading': 'جارٍ التحميل…', 'log.refresh': 'تحديث', 'log.download': 'تنزيل', 'rclog.head': 'سجل الاسترداد',
      'th.node': 'العقدة', 'th.region': 'المنطقة', 'th.route': 'المسار', 'sec.tok': 'رمز المسؤول', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery في الخدمة: القطة تراقب المفاتيح (الحدود، المنطقة، الاتصالات) وتبدّل النفق تلقائيا عند سقوط مفتاح. كل تبديل يسجل هنا.', 'sec.tok-hint': 'رمز المشرف هو كلمة مرور اللوحة: يضبط عند التشغيل الأول (المعالج) ويحفظ في data/settings.json أو المتغير AURORA_UI_TOKEN. أدخله هنا مرة واحدة.', 'sec.2fa-on': 'تفعيل 2FA', 'sec.2fa-off': 'تعطيل 2FA',
    'dev.conn': 'اتصالات البروكسي',
    'nav.conn': 'الاتصالات',
    'nav.keys-proxy': 'مفاتيح البروكسي',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },  
    hi: {
      'check.left': 'जाँचा गया', 'check.idle': 'अभी जाँच नहीं हुई', 'ru.regions': 'सेगमेंट', 'ru.custom-ph': 'कस्टम डोमेन, अल्पविराम से अलग (वैकल्पिक)',
      'dash.manage': 'प्रबंधन', 'pool.refresh-btn': 'कुंजियाँ अपडेट करें', 'pool.check-btn': 'कुंजियाँ जाँचें', 'mesh.ping-btn': 'मेश पिंग',
      'nav.warp': 'WARP', 'warp.head': 'Cloudflare WARP रिज़र्व चैनल',       'nav.dash': 'डैशबोर्ड', 'nav.keys': 'कुंजियाँ', 'nav.devices': 'डिवाइस',
      'nav.connect': 'बाहरी पहुँच', 'nav.rusegment': 'RU सेगमेंट', 'nav.tgws': 'TG-WS',
      'nav.mesh': 'मेश नेटवर्क', 'nav.mesh-join': 'कनेक्ट', 'nav.mesh-topo': 'टोपोलॉजी', 'nav.mesh-routes': 'रूट',
      'nav.update': 'अपडेट', 'nav.versions': 'संस्करण', 'nav.settings': 'सर्वर', 'nav.security': 'सुरक्षा', 'nav.logs': 'लॉग',
      'nav.group.home': 'घरेलू प्रॉक्सी', 'nav.group.upd': 'अपडेट', 'nav.group.set': 'सेटिंग्स',
      'g.you': 'आप', 'g.yours': 'आपका', 'status.on': 'ऑनलाइन', 'status.off': 'ऑफ़लाइन', 'status.warn': 'अस्थिर',
      'status.online': 'चालू', 'status.stopped': 'रोका गया', 'status.active': 'सक्रिय', 'status.dead': 'मृत',
      'status.bad': 'खराब', 'status.slow': 'धीमा', 'status.noip': 'noip', 'status.ok': 'ठीक', 'status.final': 'अंतिम',
      'status.direct': 'सीधा', 'status.enabled': 'सक्षम', 'status.disabled': 'अक्षम',
      'btn.vpn-off': '🌀 VPN चालू करें', 'btn.vpn-on': '🌀 VPN चालू', 'btn.rotate': '🎲 कुंजी बदलें',
      'btn.copy': '📋 कॉपी', 'btn.save': 'सहेजें', 'btn.login': '🔑 लॉगिन', 'btn.logout': 'लॉगआउट',
      'k.keys': 'कुंजियाँ: ', 'k.empty': 'अभी कोई कुंजी नहीं', 'k.mine': 'मेरी', 'k.github': 'github',
      'k.add-ok': 'कुंजी जोड़ी गई 🐾', 'k.add-err': 'जोड़ना विफल', 'k.need-vless': 'vless:// लिंक आवश्यक है',
      'k.active-ok': 'सक्रिय 🐾', 'k.active-err': 'सक्रिय नहीं कर सके', 'k.clean-ok': 'मृत कुंजियाँ हटाई गईं 🐾',
      'k.set-active': 'सक्रिय करें',
      'd.empty': 'अभी कोई डिवाइस नहीं',
      'c.on': 'सक्षम', 'c.off': 'अक्षम', 'c.server': 'सर्वर', 'c.qr-na': 'QR उपलब्ध नहीं', 'c.qr-na-off': 'QR ऑफ़लाइन उपलब्ध नहीं',
      'c.secret-hint': 'गुप्त कुंजियाँ केवल स्थानीय रूप से दिखती हैं। सक्षम होने पर पैनल X-Auth टोकन दें।',
      'ru.empty': 'जाँच अभी नहीं हुई', 'ru.avail': 'उपलब्ध', 'ru.unavail': 'अनुपलब्ध', 'ru.all': 'सभी डोमेन उपलब्ध ✅',
      'upd.avail': 'उपलब्ध', 'upd.cur': 'नवीनतम', 'upd.msg-avail': 'अपडेट उपलब्ध', 'upd.msg-cur': 'नवीनतम संस्करण स्थापित',
      'upd.checked': 'जाँचा गया: ', 'upd.err': 'त्रुटि', 'upd.err-hint': 'अपडेट विफल - विवरण केवल व्यवस्थापक को दिखते हैं',
      'w.mesh-nodes': 'मेश नोड:', 'w.mesh-exit': 'निकास', 'w.hub': 'हब', 'w.mesh-none': 'मेश कनेक्ट नहीं। निमंत्रण «कनेक्ट» टैब में है।', 'w.ru': 'RU डोमेन:', 'w.ru-ok': 'उपलब्ध',
      'mesh.connected': 'कनेक्टेड', 'mesh.not': 'कनेक्ट नहीं', 'mesh.member': 'सदस्य', 'mesh.hub': 'हब',
      'mesh.no-nodes': 'कोई नोड नहीं — पहला जोड़ें', 'mesh.node': 'नोड',
      'routes.empty': 'अभी कोई रूट नहीं', 'routes.active': 'सक्रिय', 'routes.off': 'बंद',
      'sec.on': 'सक्षम', 'sec.off': 'अक्षम', 'sec.access': 'केवल LAN: ', 'sec.da': 'हाँ', 'sec.no': 'नहीं', 'sec.blk': 'ब्लॉक',
      'sec.rat': 'चालू', 'sec.rat-off': 'बंद',
      'log.empty': 'लॉग खाली है', 'rec.empty': 'कोई पुनर्प्राप्ति नहीं',
      'log.err': 'लॉग उपलब्ध नहीं:',
      'rec.err': 'लॉग उपलब्ध नहीं:',
      't.err': 'सर्वर अनुपलब्ध', 't.err-gen': 'त्रुटि', 't.action-ok': 'हो गया 🐾',
      'inv.need': 'मेश निमंत्रण कोड चिपकाएँ', 'inv.bad': 'निमंत्रण aurora://invite नहीं लगता — कोड जाँचें',
      'inv.add-ok': 'नोड मेश में जोड़ा गया 🕸️', 'inv.add-err': 'कनेक्ट नहीं हो सका', 'inv.leave-none': 'डिस्कनेक्ट करने के लिए कोई नोड नहीं',
      'inv.leave-ok': 'नोड हटाए गए, मेश छोड़ा 🕸️', 'inv.leave-err': 'डिस्कनेक्ट त्रुटि', 'inv.regen-ok': 'निमंत्रण नवीनीकृत 🔄',
      'inv.regen-err': 'विफल', 'inv.copy-ok': 'निमंत्रण कॉपी किया 🔗', 'inv.empty': 'निमंत्रण अभी उपलब्ध नहीं',
      'inv.topology': 'टोपोलॉजी अपडेट हुई 🕸️',
      'set.saved': 'सेटिंग्स सहेजी गईं 🐾', 'set.save-err': 'सहेजने में त्रुटि',
      'sec.need-token': 'टोकन दर्ज करें', 'sec.accept': 'टोकन स्वीकृत, पैनल अनलॉक 🛡️', 'sec.reject': 'टोकन अस्वीकृत (401)',
      'sec.logout': 'लॉगआउट हो गया', 'sec.rotate-ok': 'Reality कुंजियाँ रोटेट हुईं 🔄', 'sec.rotate-na': 'इस बिल्ड में रोटेशन उपलब्ध नहीं',
      'upd.run-ok': 'जाँच शुरू (पृष्ठभूमि)', 'upd.check-err': 'जाँच त्रुटि', 'upd.apply-ok': 'अपडेट शुरू ⬆️',
      'upd.apply-err': 'शुरू नहीं हो सका', 'upd.admin': 'अपडेट चैनल एडमिन पैनल में प्रबंधित होता है 🐾',
      'vpn.on': 'VPN चालू 🌀', 'vpn.off': 'VPN बंद', 'vpn.err': 'त्रुटि', 'rot.ok': 'कुंजी रोटेट हुई 🎲', 'rot.err': 'रोटेट नहीं हो सकी',
      'pool.refresh': 'पूल अपडेट हुआ 🔄', 'pool.check': 'पृष्ठभूमि में कुंजी जाँच 🧪', 'mesh.ping': 'मेश पिंग शुरू 📡',
      'copy.link-ok': 'लिंक कॉपी किया 📋', 'copy.link-na': 'लिंक अभी उपलब्ध नहीं', 'ru.done': 'जाँच पूर्ण 🇷🇺',
      'ru.run': 'जाँच शुरू', 'ru.failonly': '💀 केवल समस्याएँ', 'ru.failonly-on': '💀 केवल समस्याएँ ✓',
      'tg.restarted': 'TG-WS पुनः आरंभ ✈️', 'tg.restart-err': 'पुनः आरंभ त्रुटि',
      'fmt.kb': 'KB', 'fmt.mb': 'MB', 'fmt.gb': 'GB', 'fmt.ul': 'असीमित',
      'fmt.s': ' से', 'fmt.min': ' मिनट', 'fmt.h': ' घंटे', 'fmt.d': ' दिन',
      'dash.mode': 'मोड', 'dash.ip': 'एग्ज़िट IP', 'dash.conns': 'कनेक्शन', 'dash.traffic': 'ट्रैफ़िक ↓ / ↑', 'dash.mesh-nodes': 'Mesh नोड',
      'upd.details': 'विवरण', 'upd.now': 'अपडेट', 'w.proxy': 'प्रॉक्सी स्थिति', 'w.check-ru': 'जाँचें',
      'keys.uri-ph': 'vless://… अपना लिंक पेस्ट करें (Reality)', 'keys.add': 'अपनी कुंजी', 'keys.clean': 'मृत हटाएँ', 'keys.src': 'github + अपनी',
      'th.tag': 'टैग', 'th.source': 'स्रोत', 'th.status': 'स्थिति', 'th.ping': 'Ping', 'th.exit': 'एग्ज़िट IP', 'th.sites': 'Sites',
      'dev.head': 'नेटवर्क में डिवाइस', 'th.device': 'डिवाइस', 'th.conn': 'Conn', 'th.dl': '↓ डाउनलोड', 'th.ul': '↑ अपलोड',
      'cx.head': 'बाहरी कनेक्शन', 'cx.hint': 'आपके प्रॉक्सी के लिए तैयार vless-लिंक। इसे v2rayN / v2rayNG / NekoBox में पेस्ट करें — ट्रैफ़िक कहीं से भी इस सर्वर से होकर जाएगा।', 'cx.addr': 'पता', 'cx.port': 'पोर्ट', 'cx.uuid': 'UUID', 'cx.sni': 'SNI',
      'ru.partial': 'आंशिक', 'ru.hint': 'रूसी संसाधनों की सीधी उपलब्धता सर्वर से (VPN के बिना)। यदि सेगमेंट काम करता है — RU साइटें प्रॉक्सी के बिना खुलती हैं।', 'ru.ok': 'उपलब्ध', 'ru.bad': 'समस्याएँ', 'ru.med': 'माध्य', 'ru.ts': 'जाँचा गया',
      'ru.check-now': 'अभी जाँचें', 'th.domain': 'डोमेन', 'th.time': 'समय',
      'tgws.head': 'Telegram WS-प्रॉक्सी', 'tgws.proc': 'प्रक्रिया', 'tgws.secret': 'गुप्त', 'tgws.restart': 'TG-WS पुनः आरंभ',
      'tgws.link': 'क्लाइंट लिंक',
      'tgws.copy': 'कॉपी',
      'mj.head': 'Mesh नेटवर्क से जुड़ें', 'mj.p': 'आपका प्रॉक्सी निजी Aurora mesh नेटवर्क का हिस्सा हो सकता है। यह अन्य सदस्यों के विशेष स्थानों, स्वचालित ब्लॉक-बायपास और बैकअप रूट्स तक पहुँच देता है।',
      'mj.invite-ph': 'Mesh इन्वाइट कोड पेस्ट करें (जैसे: aurora-home-a1b2c3d4)', 'mj.join': 'कनेक्ट', 'mj.st': 'Mesh स्थिति', 'mj.name': 'Mesh नाम', 'mj.role': 'भूमिका',
      'mj.nodes': 'उपलब्ध नोड', 'mj.ping': 'हब तक ping', 'mj.enc': 'एन्क्रिप्शन', 'mj.what': 'Mesh क्या देता है',
      'mj.leave': 'Mesh छोड़ें', 'mj.regen': 'इन्वाइट अपडेट',
      'mt.hint': 'आपका प्रॉक्सी (केंद्र में) और अन्य mesh सदस्यों के नोड। कनेक्शन सक्रिय हैं यदि ट्रैफ़िक उनसे होकर जाता है।',
      'mrt.hint': 'नियम कि कौन-सा ट्रैफ़िक किस नोड से इंटरनेट जाता है। क्रम ऊपर से नीचे।', 'th.what': 'क्या', 'th.via': 'कहाँ', 'th.proto': 'प्रोटोकॉल',
      'th.date': 'दिनांक',
      'upd.apply': 'अभी अपडेट करें', 'upd.auto': 'ऑटो-अपडेट', 'upd.auto-hint': 'अपडेट GitHub रिलीज़ से होता है। बाइनरी डाउनलोड, सत्यापित, परमाणु रूप से बदली जाती है — प्रॉक्सी कुछ सेकंड में पुनः आरंभ हो जाता है।',
      'upd.src': 'अपडेट स्रोत', 'th.param': 'पैरामीटर', 'upd.repo': 'रिपॉज़िटरी', 'upd.sig': 'हस्ताक्षर जाँच', 'upd.rollback': 'विफलता पर रोलबैक',
      'upd.check-now': 'अभी जाँचें', 'upd.stable': 'stable — केवल स्थिर', 'upd.rc': 'rc — रिलीज़ उम्मीदवार', 'upd.nightly': 'nightly — रात्रि बिल्ड',
      'upd.mode-auto': 'ऑटो-अपडेट चालू', 'upd.mode-notify': 'केवल सूचित करें', 'upd.mode-off': 'जाँच न करें',
      'ver.head': 'संस्करण इतिहास',
      'set.head': 'सर्वर पैरामीटर', 'set.host': 'होस्ट', 'set.port': 'Xray पोर्ट', 'set.ver': 'संस्करण', 'set.uptime': 'अपटाइम',
      'set.common': 'सामान्य', 'set.vis': 'टैब दृश्यता', 'set.show-mesh': 'मेश नेटवर्क सक्षम करें', 'set.mesh': 'Mesh', 'set.name-ph': 'सर्वर नाम', 'set.meshid-ph': 'Mesh ID', 'set.copy-invite': 'इन्वाइट कॉपी',
      'sec.hint': 'पैनल admin टोकन और बाहरी Reality कुंजियाँ। लाइव कॉन्फ़िग बदलता है।', 'sec.panel': 'पैनल', 'sec.tok-ph': 'Admin टोकन (Bearer) — POST /api/* के लिए आवश्यक', 'sec.acc-v': 'पहुँच', 'sec.pbk-ph': 'सार्वजनिक कुंजी', 'sec.rotate': 'कुंजी रोटेट',
      'log.head': 'सिस्टम लॉग', 'log.loading': 'लोड हो रहा…', 'log.refresh': 'रिफ़्रेश', 'log.download': 'डाउनलोड', 'rclog.head': 'रिकवरी जर्नल',
      'th.node': 'नोड', 'th.region': 'क्षेत्र', 'th.route': 'रूट', 'sec.tok': 'Admin टोकन', 'sec.reality': 'Reality',
        'theme.sun': '🌙', 'theme.moon': '☀️',
  'rec.hint': 'Recovery कर्तव्य पर: बिल्ली खुद कुंजियाँ देखती है (सीमा, क्षेत्र, कनेक्शन) और कुंजी गिरने पर टनल बदल देती है। हर बदलाव यहाँ दर्ज होगा।', 'sec.tok-hint': 'एडमिन टोकन आपका पैनल पासवर्ड है: पहली बार के विज़ार्ड में सेट होता है और data/settings.json या AURORA_UI_TOKEN में रहता है। इसे यहाँ एक बार डालें।', 'sec.2fa-on': '2FA चालू करें', 'sec.2fa-off': '2FA बंद करें',
    'dev.conn': 'प्रॉक्सी कनेक्शन',
    'nav.conn': 'कनेक्शन',
    'nav.keys-proxy': 'प्रॉक्सी कुंजियाँ',

      'nav.service': 'Сервис',
      'svc.diag.head': 'Диагностика',
      'svc.diag.hint': 'Одна кнопка проверяет канал целиком: порт xray, прямой выход, выход через прокси, выходной IP, DNS, TG-WS и резервные каналы. Запускается в фоне.',
      'svc.diag.run': 'Проверить всё',
      'svc.diag.running': 'проверка идёт…',
      'svc.diag.empty': 'проверка ещё не запускалась',
      'svc.diag.c1': 'Проверка',
      'svc.diag.c2': 'Статус',
      'svc.diag.c3': 'Время',
      'svc.diag.c4': 'Подробность',
      'svc.diag.ok': 'порядок',
      'svc.diag.bad': 'проблема',
      'svc.diag.skip': '—',
      'svc.speed.head': 'Замер скорости',
      'svc.speed.hint': 'Замер идёт через тот же mixed-порт, что используете вы. Скачивается 5 МБ и отправляется 1 МБ — при дорогом канале жмите по необходимости.',
      'svc.speed.run': 'Замерить',
      'svc.speed.ping': 'Пинг',
      'svc.speed.down': 'Загрузка',
      'svc.speed.up': 'Отдача',
      'svc.speed.target': 'Сервер',
      'svc.speed.empty': 'замер ещё не выполнялся',
      'svc.speed.col-down': '↓ Мбит/с',
      'svc.speed.col-up': '↑ Мбит/с',
      'svc.auto.head': 'Автопроверка ключей',
      'svc.auto.hint': 'Проверять пул по расписанию: мёртвые ключи уходят сами, панель поднимает живой. Журнал — последние события.',
      'svc.auto.enable': 'Включить автопроверку',
      'svc.auto.run': 'Проверить сейчас',
      'svc.auto.next': 'Следующий запуск:',
      'svc.auto.empty': 'событий пока нет',
      'svc.backup.head': 'Бэкап и восстановление',
      'svc.backup.hint': 'Настройки, пул ключей и конфиги WARP/MASQUE упаковываются в ZIP, зашифрованный паролем. Порты и учётные данные панели в архив не попадают.',
      'svc.backup.pass-ph': 'Пароль архива (минимум 8 символов)',
      'svc.backup.export': 'Скачать бэкап',
      'svc.backup.pick': 'Выбрать файл',
      'svc.backup.restore': 'Восстановить',
      'svc.backup.pass-err': 'Пароль архива должен быть не короче 8 символов',
      'svc.backup.no-file': 'Сначала выберите файл архива',
      'svc.backup.big': 'Файл больше 8 МБ — это не похоже на бэкап',
      'svc.backup.export-ok': 'Архив создан и скачивается 🗄️',
      'svc.backup.import-ok': 'Бэкап восстановлен 🐾',
      'svc.fo.head': 'Авто-переключение резерва',
      'svc.fo.hint': 'Диспетчер следит за VLESS-пулом, MASQUE и WARP: основной канал умер — трафик уходит на живой резерв, ожил — возвращается. Ручной выбор канала ставит паузу.',
      'svc.fo.enable': 'Включить диспетчер',
      'svc.fo.run': 'Проверить сейчас',
      'svc.fo.decision': 'Решение:',
      'svc.fo.empty': 'переключений пока нет',
      'svc.fo.held': 'пауза',
      'svc.fo.vless': 'VLESS-пул',
      'svc.fo.reserve': 'резерв MASQUE/WARP',
      'svc.fo.direct': 'прямой выход',
      'svc.nt.head': 'TG-уведомления',
      'svc.nt.hint': 'Бот сообщает о переключениях канала, смене выходного IP, мёртвом пуле и обновлениях. Токен хранится в шифрованных настройках и не попадает в журнал.',
      'svc.nt.enable': 'Включить уведомления',
      'svc.nt.test': 'Отправить тест',
      'svc.nt.token-ph': 'Токен бота (BotFather)',
      'svc.nt.chat-ph': 'chat_id',
      'svc.nt.empty': 'сообщений пока нет',
      'svc.nt.unconf': 'не настроен',
      'svc.nt.test-ok': 'Тестовое сообщение отправлено 📨',
      'svc.nt.keep': 'Пустые поля оставляют прежние значения',
      'svc.exp.head': 'Экспорт клиентского конфига',
      'svc.exp.hint': 'Готовый профиль для подключения к этому серверу: v2rayN (ссылка), sing-box (JSON), Clash.Meta (YAML). Нужен включённый внешний VLESS.',
      'svc.exp.build': 'Собрать',
      'svc.exp.copy': 'Копировать',
      'svc.exp.empty': 'профиль ещё не собран',
      'svc.exp.ok': 'Профиль собран 🐾',
      'svc.exp.nothing': 'Сначала соберите профиль',
      'svc.exp.copied': 'Профиль скопирован 📋',
      'svc.ab.head': 'Плановый бэкап',
      'svc.ab.hint': 'Архив по расписанию тем же шифрованным ZIP. Храним N последних копий, старые удаляются. Пароль расписания хранится в настройках панели.',
      'svc.ab.enable': 'Включить расписание',
      'svc.ab.run': 'Сделать сейчас',
      'svc.ab.pass-ph': 'Пароль расписания (минимум 8 символов)',
      'svc.ab.download': 'Скачать',
      'svc.ab.empty': 'событий пока нет',
      'svc.ab.no-file': 'Сначала выберите архив',
      'svc.ab.dl-ok': 'Архив скачивается 🗄️',
      'mesh.id-local': 'This node issues the invite; until then, your node id is shown.',
      'routes.local': 'Mesh routes are applied locally, without a head server.',

    },
  
  };
  /* ================= I18N / CORE ================= */
  function langNow() {
    var l = 'ru';
    try { l = localStorage.getItem(LS.lang) || 'ru'; } catch (e) { }
    return (I18N[l] ? l : 'ru');
  }
  function _t(k) {
    var dict = I18N[langNow()];
    if (dict && dict[k] !== undefined) return dict[k];
    return (I18N.ru[k] !== undefined) ? I18N.ru[k] : k;
  }
  function lab(tab) {
    var l = _t(tab.l);
    return (l === tab.l && tab.f) ? tab.f : l;
  }
  function $(id) { return document.getElementById(id); }
  function q(sel, root) { return (root || document).querySelector(sel); }
  function qa(sel, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(sel));
  }
  function put(id, v) { var e = $(id); if (e) e.textContent = (v == null ? '' : String(v)); return e; }
  function putIn(sel, v, root) {
    var e = q(sel, root);
    if (e) e.textContent = (v == null ? '' : String(v));
    return e;
  }
  function setVal(id, v) { var e = $(id); if (e) e.value = (v == null ? '' : String(v)); return e; }
  function cls(sel, name, on, root) {
    var e = q(sel, root);
    if (e) e.classList.toggle(name, !!on);
    return e;
  }
  function view(name) { return $('t-' + name); }
  function bodyOf(name) {
    var s = view(name);
    return s ? s.querySelector('tbody') : null;
  }
  function esc(s) {
    return (s == null ? '' : String(s)).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtB(n) {
    if (n == null || isNaN(n)) return '0';
    n = +n;
    if (n < 1024) return n + ' Б';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' КБ';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' МБ';
    return (n / 1073741824).toFixed(2) + ' ГБ';
  }
  function fmtNum(n) { return (n == null || isNaN(n)) ? '–' : String(n); }
  function fmtTs(s) {
    if (s == null || !s) return '–';
    s = +s;
    if (s < 60) return Math.round(s) + ' с';
    if (s < 3600) return Math.floor(s / 60) + ' мин';
    if (s < 86400) return Math.floor(s / 3600) + ' ч';
    return Math.floor(s / 86400) + ' д';
  }
  function fmtDate(ts) {
    if (!ts) return '–';
    var d = new Date(+ts * 1000), p = function (x) { return x < 10 ? '0' + x : '' + x; };
    return d.getDate() + '.' + p(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function median(arr) {
    var a = (arr || []).filter(function (x) { return x != null && x > 0; }).map(Number).sort(function (a, b) { return a - b; });
    if (!a.length) return null;
    var m = Math.floor(a.length / 2);
    return a.length % 2 ? a[m] : Math.round((a[m - 1] + a[m]) / 2);
  }
  function _ruOk(r) { return !!r && (r.ok === true || (r.code && r.code > 0)); }
  function localTrusted() {
    var h = (location && location.hostname || '').toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || !!secTok();
  }
  function mask(v, n) {
    if (v == null || v === '' || v === '-') return '–';
    if (localTrusted()) return String(v);
    return new Array(Math.min(Math.max(String(v).length, 4), n || 12) + 1).join('•');
  }
  function toast(msg, ok, ms) {
    var t = $('toast');
    if (!t) {
      t = document.createElement('div');
      t.id = 'toast';
      t.setAttribute('role', 'status');
      t.style.cssText = 'position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:200;max-width:min(90vw,640px);padding:12px 20px;border-radius:14px;background:#0e0e11;color:#fff;font-size:13.5px;box-shadow:0 14px 40px rgba(0,0,0,.28);opacity:0;pointer-events:none;transition:opacity .18s,transform .18s';
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.style.background = ok === false ? '#7f1d1d' : '#0e0e11';
    t.style.opacity = '1';
    t.style.transform = 'translateX(-50%) translateY(0)';
    clearTimeout(t._tm);
    // A-949: oshibku s prichinoy nuzhno uspet prochitat (byla 2.5 s).
    t._tm = setTimeout(function () { t.style.opacity = '0'; }, ms || 2500);
  }
  function secTok() { try { return localStorage.getItem(LS.sec) || ''; } catch (e) { return ''; } }
  function authHdr() {
    var h = { 'Content-Type': 'application/json', 'X-Aurora-Request': '1' };
    h['Origin'] = (location && location.origin) || '';
    var p = '';
    try { p = sessionStorage.getItem('aurora_token') || ''; } catch (e) { }
    if (p) h['X-Auth'] = p;
    var t = secTok();
    if (t) h['Authorization'] = 'Bearer ' + t;
    var f = '';
    try { f = sessionStorage.getItem(LS.tfa) || ''; } catch (e) { }
    if (f) { h['X-2FA'] = f; h['X-2FA-Pin'] = f; }
    return h;
  }
  function getJSON(url) {
    return fetch(url, { cache: 'no-store', headers: authHdr() }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok && !j.error) j.error = 'HTTP_' + r.status;
        return j;
      });
    }).catch(function () { return { error: 'network' }; });
  }
  function postJSON(url, data) {
    var body = data ? JSON.stringify(data) : '';
    return fetch(url, { method: 'POST', headers: authHdr(), body: body })
      .then(function (r) {
        var ct = (r.headers.get('content-type') || '').toLowerCase();
        return r.text().then(function (txt) {
          var j = null;
          if (txt && txt.length) {
            try { j = JSON.parse(txt); } catch (e) { j = null; }
          }
          if (j && typeof j === 'object') {
            if (!r.ok) {
              if (j.ok === undefined) j.ok = false;
              var reason = String(j.error || j.msg || '').trim();
              j.error = 'HTTP ' + r.status + (reason ? ' · ' + reason : '');
            }
            return j;
          }
          var err = { ok: false };
          err.error = r.ok ? 'invalid response' : 'HTTP ' + r.status;
          return err;
        });
      })
      .catch(function () { return { ok: false, error: 'network error' }; });
  }
  function downloadBlob(blob, name) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = name || 'aurora.bin';
    document.body.appendChild(a); a.click();
    setTimeout(function () {
      URL.revokeObjectURL(url);
      if (a.parentNode) a.parentNode.removeChild(a);
    }, 200);
  }
  function downloadJson(url, data, fallbackName) {
    return fetch(url, { method: 'POST', headers: authHdr(), body: JSON.stringify(data || {}) })
      .then(function (r) {
        if (!r.ok) return r.text().then(function (txt) {
          var e = {};
          try { e = JSON.parse(txt); } catch (x) { }
          throw new Error((e && e.error) || ('HTTP ' + r.status));
        });
        var cd = r.headers.get('content-disposition') || '';
        var m = /filename="?([^";]+)"?/i.exec(cd);
        return r.blob().then(function (blob) { downloadBlob(blob, m ? m[1] : fallbackName); });
      }).then(function () { toast(_t('svc.backup.export-ok'), true); })
        .catch(function (e) { toast(String((e && e.message) || e), false); });
  }
  /* Поля, которые в прототипе не имеют id: создаём настоящие элементы формы,
     если их ещё нет (HTML контракт может поставлять их со старыми id). */
  function ensureInput(id, opts) {
    var e = $(id);
    if (e) return e;
    opts = opts || {};
    e = document.createElement(opts.tag || 'input');
    e.id = id;
    if (opts.type) e.type = opts.type;
    if (opts.placeholder) e.placeholder = opts.placeholder;
    if (opts.value != null) e.value = opts.value;
    if (opts.hidden !== false) { e.style.position = 'absolute'; e.style.width = '1px'; e.style.height = '1px'; e.style.opacity = '0'; e.style.pointerEvents = 'none'; }
    var root = view(opts.tab || '') || document.body;
    if (opts.parent) {
      var p = q(opts.parent, root);
      if (p) root = p;
    }
    root.appendChild(e);
    return e;
  }
  function mkBtn(act, label, extraCls, attrs) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn sm' + (extraCls ? ' ' + extraCls : '');
    b.textContent = label;
    if (act) b.setAttribute('data-act', act);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) { b.setAttribute(k, String(attrs[k])); });
    return b;
  }
  function badgeHtml(text, kind) {
    return '<span class="badge ' + (kind || 'info') + '">' + esc(text) + '</span>';
  }
  function emptyRow(cols, text) {
    return '<tr><td colspan="' + cols + '" class="empty">' + esc(text) + '</td></tr>';
  }
  function legacyCopy(val, done) {
    var ta = document.createElement('textarea');
    ta.value = val; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { toast(_t('copy.link-na')); }
    document.body.removeChild(ta);
  }
  function copyText(val) {
    if (!val) { toast(_t('copy.link-na'), false); return; }
    var done = function () { toast(_t('copy.link-ok'), true); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(done).catch(function () { legacyCopy(val, done); });
    } else { legacyCopy(val, done); }
  }
  function qrRender(box, text, cell) {
    if (!box) return false;
    box.innerHTML = '';
    if (!text || typeof qrcode !== 'function') { return false; }
    try {
      var qr = qrcode(0, 'M');
      qr.addData(String(text));
      qr.make();
      box.innerHTML = qr.createSvgTag({ cellSize: cell || 3, margin: 2, scalable: true });
      return true;
    } catch (e) { return false; }
  }

  /* ================= THEME / LANGUAGE / A11Y ================= */
  var THEME_VARS = {
    '--bg': '#0e0e11', '--surface': '#18181d', '--surface-2': '#212127',
    '--surface-3': '#26262e', '--ink': '#f4f4f7', '--ink-2': '#c4c4cc',
    '--ink-3': '#8f8f98', '--ink-4': '#52525b', '--line': '#2c2c35',
    '--line-2': '#373742'
  };
  function applyTheme() {
    var th = 'light';
    try { th = localStorage.getItem(LS.theme) || 'light'; } catch (e) { }
    document.documentElement.setAttribute('data-theme', th);
    Object.keys(THEME_VARS).forEach(function (k) {
      if (th === 'dark') document.documentElement.style.setProperty(k, THEME_VARS[k]);
      else document.documentElement.style.removeProperty(k);
    });
    var tb = $('theme-btn');
    if (tb) tb.textContent = th === 'dark' ? _t('theme.sun') : _t('theme.moon');
  }
  function toggleTheme() {
    var th = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem(LS.theme, th); } catch (e) { }
    applyTheme();
  }
  function applyLang() {
    var l = langNow();
    var sel = $('lang-sel');
    if (sel) sel.value = l;
    document.documentElement.setAttribute('dir', (l === 'ar') ? 'rtl' : 'ltr');
    document.documentElement.setAttribute('lang', l);
    qa('[data-i18n]').forEach(function (n) { n.textContent = _t(n.getAttribute('data-i18n')); });
    qa('[data-i18n-placeholder]').forEach(function (n) { n.placeholder = _t(n.getAttribute('data-i18n-placeholder')); });
    qa('.group-tab').forEach(function (b) {
      var k = b.getAttribute('data-g');
      var kk = k === 'home' ? 'nav.group.home' : k === 'updates' ? 'nav.group.upd' : k === 'settings' ? 'nav.group.set' : 'nav.mesh';
      var t = _t(kk);
      if (t !== kk) {
        var ic = (b.textContent || '').charAt(0);
        b.textContent = ic + ' ' + t;
      }
    });
    qa('.subnav-item').forEach(function (b) {
      var tab = tabByName(b.getAttribute('data-t'));
      if (tab) b.textContent = lab(tab);
    });
    applyTheme();
    renderAll(V.S || {});
    if (document.body) document.body.classList.remove('pre-lang');
  }
  function setLang(l) {
    if (!I18N[l]) l = 'ru';
    try { localStorage.setItem(LS.lang, l); } catch (e) { }
    applyLang();
  }
  function initA11y() {
    var s = $('subnav');
    if (s) s.setAttribute('role', 'tablist');
    qa('.switch, .hero-switch').forEach(function (w) {
      w.setAttribute('role', 'switch');
      w.setAttribute('aria-checked', w.classList.contains('on') ? 'true' : 'false');
      w.tabIndex = 0;
    });
    qa('button, select, input, textarea, .switch, .hero-switch').forEach(function (n) {
      n.addEventListener('focus', function () { n.style.boxShadow = '0 0 0 4px rgba(168,85,247,.25)'; });
      n.addEventListener('blur', function () { n.style.boxShadow = ''; });
    });
  }

  /* ================= NAVIGATION: 4 groups -> 17 screens ================= */
  var GROUPS = {
    home: [
      { t: 'dashboard', l: 'nav.dash', f: 'Обзор' },
      { t: 'keys', l: 'nav.keys', f: 'Ключи' },
      { t: 'warp', l: 'nav.warp', f: 'WARP' },
      { t: 'masque', l: 'nav.masque', f: 'MASQUE' },
      { t: 'devices', l: 'nav.devices', f: 'Устройства' },
      { t: 'connect', l: 'nav.connect', f: 'Внешний доступ' },
      { t: 'rusegment', l: 'nav.rusegment', f: 'Ру-сегмент' },
      { t: 'tgws', l: 'nav.tgws', f: 'TG-WS' }
    ],
    mesh: [
      { t: 'mesh-join', l: 'nav.mesh-join', f: 'Подключение' },
      { t: 'mesh-topo', l: 'nav.mesh-topo', f: 'Топология' },
      { t: 'mesh-routes', l: 'nav.mesh-routes', f: 'Маршруты' }
    ],
    updates: [
      { t: 'update', l: 'nav.update', f: 'Обновление' },
      { t: 'versions', l: 'nav.versions', f: 'Версии' }
    ],
    settings: [
      { t: 'service', l: 'nav.service', f: 'Сервис' },
      { t: 'settings', l: 'nav.settings', f: 'Сервер' },
      { t: 'security', l: 'nav.security', f: 'Безопасность' },
      { t: 'logs', l: 'nav.logs', f: 'Логи' }
    ]
  };
  var GROUP = 'home';
  var POLL = null;
  function tabByName(t) {
    for (var g in GROUPS) {
      if (!Object.prototype.hasOwnProperty.call(GROUPS, g)) continue;
      var found = GROUPS[g].filter(function (x) { return x.t === t; })[0];
      if (found) return found;
    }
    return null;
  }
  function groupOf(t) {
    for (var g in GROUPS) {
      if (!Object.prototype.hasOwnProperty.call(GROUPS, g)) continue;
      if (GROUPS[g].some(function (x) { return x.t === t; })) return g;
    }
    return 'home';
  }
  function renderSubnav(group) {
    var s = $('subnav');
    if (!s || !GROUPS[group]) return;
    GROUP = group;
    s.innerHTML = '';
    s.setAttribute('role', 'tablist');
    GROUPS[group].forEach(function (tab) {
      var b = document.createElement('button');
      b.className = 'subnav-item';
      b.setAttribute('data-t', tab.t);
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', 'false');
      b.tabIndex = -1;
      b.textContent = lab(tab);
      // Клики навигации вешаем здесь: кнопки создаются динамически и
      // bindActions() (выполняется до bootstrap) их ещё не видит.
      b.addEventListener('click', function () { activateTab(tab.t); });
      s.appendChild(b);
    });
  }
  function setGroup(group) {
    if (!GROUPS[group]) return;
    qa('.group-tab').forEach(function (b) {
      var on = b.getAttribute('data-g') === group;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    renderSubnav(group);
  }
  function activateTab(t) {
    CFG.tab = t;
    qa('.subnav-item').forEach(function (b) {
      var on = b.getAttribute('data-t') === t;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
    });
    qa('.tab').forEach(function (v) { v.classList.toggle('active', v.id === 't-' + t); });
    if (window.scrollTo) window.scrollTo({ top: 0, behavior: 'smooth' });
    clearInterval(POLL);
    POLL = setInterval(function () { refreshTab(); }, 15000);
    loadTab(t);
  }
  function navTo(t) {
    t = t || 'dashboard';
    if (!tabByName(t)) t = 'dashboard';
    var g = groupOf(t);
    if (g !== GROUP) setGroup(g);
    activateTab(t);
  }
  function refreshTab() {
    if (CFG.tab === 'dashboard') loadState(true);
    else loadTab(CFG.tab);
  }
  function loadTab(t) {
    if (!t) return;
    if (t === 'dashboard') { renderAll(V.S || {}); return; }
    if (t === 'keys' || t === 'devices' || t === 'connect' || t === 'rusegment') {
      renderAll(V.S || {});
      return;
    }
    if (t === 'logs') loadLog();
    if (t === 'update' || t === 'versions') { loadUpdate(); if (t === 'versions') loadVersions(); }
    if (t === 'mesh-join' || t === 'mesh-topo') loadMesh();
    if (t === 'mesh-routes') { loadMesh(); loadRoutes(); }
    if (t === 'settings') loadSettings();
    if (t === 'security') loadSecurity();
    if (t === 'tgws') loadTG();
    if (t === 'service') loadService();
    if (t === 'warp') getJSON('/api/warp').then(function (w) { warpRender(w || {}); });
    if (t === 'masque') getJSON('/api/masque').then(function (m) { masqueRender(m || {}); });
  }
  function loadState(soft) {
    getJSON('/api/state').then(function (j) {
      V.S = j || {};
      renderAll(soft);
      if (j.setup_complete === false) setupShow();
    }).catch(function () {
      if (!soft) toast(_t('t.err'), false);
    });
  }

  /* ================= DASHBOARD ================= */
  function renderPills(S) {
    var pills = qa('.status-pills .sp');
    if (pills[0]) cls('.dot', 'on', !!S.vpn_mode, pills[0]);
    if (pills[1]) pills[1].lastChild.nodeValue = 'Mesh · ' + fmtNum(S.mesh_nodes || 0);
    if (pills[2]) pills[2].textContent = (S.egress_ip && S.egress_ip !== '-') ? S.egress_ip : '–';
    if (pills[3]) pills[3].textContent = 'v' + (S.version || '2.0.0');
    put('brand-version', 'v' + (S.version || '2.0.0') + ' · ' + (S.version_name || 'Кот-хозяин'));
    var bv = q('.brand-ver');
    if (bv) bv.textContent = 'v' + (S.version || '2.0.0') + ' · ' + (S.version_name || 'Кот-хозяин');
  }
  function renderDashboard(S) {
    var v = view('dashboard');
    if (!v) return;
    var on = !!S.vpn_mode;
    var title = q('.hero-title', v);
    if (title) title.innerHTML = '<span class="check">✓</span>' + esc(on ? _t('status.online') : _t('status.direct'));
    var sub = q('.hero-sub', v);
    if (sub) sub.innerHTML = _t('dash.mode') + ' · <code>' + esc(S.vless_now || '—') + '</code>';
    var vals = qa('.hero-stat-value', v);
    if (vals[0]) vals[0].textContent = (S.egress_ip && S.egress_ip !== '-') ? S.egress_ip : '–';
    if (vals[1]) vals[1].textContent = (S.vless_now && S.vless_now !== '-') ? S.vless_now : '–';
    var ping = '–';
    var ks = S.keys || [];
    var alive = ks.filter(function (k) { return k.ping_ms > 0; });
    if (alive.length) ping = Math.round(median(alive.map(function (k) { return k.ping_ms; }))) + ' мс';
    if (vals[2]) vals[2].textContent = ping;
    var sw = q('.hero-switch', v);
    if (sw) { sw.classList.toggle('on', on); sw.setAttribute('aria-checked', on ? 'true' : 'false'); }
    var cards = qa('.bento > .card', v);
    function card(i, value, info) {
      var c = cards[i];
      if (!c) return;
      putIn('.stat-value', value, c);
      putIn('.stat-sub', info, c);
    }
    var active = ks.filter(function (k) { return k.is_active; }).length;
    card(0, String(ks.length), active + ' ' + _t('status.active'));
    card(1, fmtNum(S.mesh_nodes || 0), (S.show_mesh === false) ? _t('sec.off') : _t('status.online'));
    card(2, ':' + fmtNum(S.xray_port || 8443), S.vless_ext && S.vless_ext.configured ? _t('status.enabled') : _t('status.disabled'));
    card(3, ':' + fmtNum(S.tgws_port || 443), S.tgws_enabled === false ? _t('status.stopped') : _t('status.online'));
    var act = q('.activity', v);
    if (act) {
      var events = [];
      var cp = S.check_progress || {};
      if (cp.msg) events.push(['ok', cp.msg, cp.current ? (cp.current + '/' + cp.total) : '']);
      var w = S.warp || {};
      if (w.configs && w.configs.length) {
        var best = w.configs.filter(function (c) { return c.egress && c.egress !== '-'; })[0];
        events.push([best ? 'ok' : 'warn', 'WARP · ' + (best ? (best.name + ' → ' + best.egress) : _t('w.mesh-none')), '']);
      }
      var m = S.masque || {};
      if (m.name || m.egress) events.push(['ok', 'MASQUE · ' + (m.name || '—') + (m.egress && m.egress !== '-' ? ' → ' + m.egress : ''), '']);
      if (!events.length) events.push(['warn', _t('check.idle'), '—']);
      act.innerHTML = events.slice(0, 5).map(function (e) {
        return '<li><span class="ev-dot ' + e[0] + '"></span>' + esc(e[1]) + '<span class="ev-time">' + esc(e[2]) + '</span></li>';
      }).join('');
    }
    renderPills(S);
  }
  function renderCheckProgress(S) {
    var cp = S.check_progress || {};
    if (cp.state !== 'idle' || cp.msg) {
      if (cp.state === 'running') toast(_t('check.left') + ': ' + (cp.current || 0) + '/' + (cp.total || 0), true, 1200);
    }
  }

  /* ================= KEYS ================= */
  function renderKeys(S) {
    var rows = bodyOf('keys');
    var v = view('keys');
    if (!rows || !v) return;
    var ks = S.keys || [];
    var sub = q('.page-head .sub', v);
    if (sub) sub.textContent = _t('k.keys') + ks.length;
    ensureInput('keyuri', { tab: 'keys', placeholder: _t('keys.uri-ph'), hidden: false });
    if (!ks.length) { rows.innerHTML = emptyRow(7, _t('k.empty')); return; }
    var h = '';
    ks.forEach(function (k) {
      var st = 'info', txt = _t('status.ok');
      if (k.is_active) { st = 'grad'; txt = _t('status.active'); }
      else if (k.dead) { st = 'err'; txt = _t('status.dead'); }
      else if (k.status === 'bad') { st = 'err'; txt = _t('status.bad'); }
      else if (k.status === 'slow') { st = 'warn'; txt = _t('status.slow'); }
      else if (k.status === 'noip') { st = 'info'; txt = _t('status.noip'); }
      h += '<tr>'
        + '<td><code>' + esc(k.tag || '—') + '</code> ' + (k.is_active ? badgeHtml(txt, st) : '') + '</td>'
        + '<td class="mono">' + esc((k.host || '—') + (k.port ? ':' + k.port : '')) + '</td>'
        + '<td>' + badgeHtml(txt, st) + '</td>'
        + '<td class="mono">' + (k.ping_ms ? Math.round(k.ping_ms) + ' мс' : '–') + '</td>'
        + '<td class="mono">' + esc(k.exit_ip || '–') + '</td>'
        + '<td class="mono">' + (k.sites_ok != null ? fmtNum(k.sites_ok) : '–') + '</td>'
        + '<td>' + (k.is_active ? '' :
            '<button class="btn sm" data-act="key-activate" data-tag="' + esc(k.tag || '') + '">' + esc(_t('k.set-active')) + '</button> ')
        + '</td></tr>';
    });
    rows.innerHTML = h;
    qa('tr', rows).forEach(function (tr, i) {
      var k = ks[i], td = tr.lastElementChild;
      if (!k) return;
      var del = mkBtn('toast', '🗑', 'danger', { 'data-msg': _t('t.action-ok') + ' · ' + k.tag });
      del.addEventListener('click', function () {
        if (!k.uri) { toast(_t('t.err-gen'), false); return; }
        postJSON('/api/keys/remove', { uri: k.uri }).then(function (res) {
          toast(res && res.ok ? _t('t.action-ok') : _t('t.err-gen'), !!(res && res.ok));
          loadState(true);
        });
      });
      td.appendChild(del);
    });
  }
  function activeKeyTag() {
    var ks = (V.S && V.S.keys) || [];
    var c = ks.filter(function (k) { return !k.is_active && !k.dead && k.status !== 'bad'; })[0];
    return c ? c.tag : '';
  }

  /* ================= WARP / MASQUE ================= */
  var WARP_PROBE_BUSY = false;
  var WARP_STATE = null;
  var WARP_USE_BUSY = false;
  function warpRender(w) {
    w = (w && typeof w === 'object') ? w : {};
    WARP_STATE = w;
    var v = view('warp');
    if (!v) return;
    var mode = String(w.mode || 'off');
    var cfgs = (w.configs && w.configs.length) ? w.configs : [];
    var cur = String(w.name || '');
    var cards = qa('.bento > .card', v);
    if (cards[0]) {
      var mv = q('.stat-value', cards[0]);
      if (mv) mv.textContent = mode;
      qa('.seg button', cards[0]).forEach(function (b) {
        b.classList.toggle('active', b.textContent.trim() === mode);
        b.setAttribute('aria-selected', b.textContent.trim() === mode ? 'true' : 'false');
      });
    }
    if (cards[1]) {
      q('.stat-value', cards[1]).textContent = String(cfgs.length);
      q('.stat-sub', cards[1]).textContent = cfgs.filter(function (c) { return c.egress && c.egress !== '-'; }).length
        + ' ' + _t('status.online') + ' · ' + (cfgs.length ? (cur || '—') : _t('k.empty'));
    }
    if (cards[2]) {
      var best = cfgs.filter(function (c) { return c.egress && c.egress !== '-'; })[0];
      q('.stat-value', cards[2]).textContent = best ? best.egress : '–';
      q('.stat-sub', cards[2]).textContent = best ? (best.name || mode) : _t('check.idle');
    }
    var rows = bodyOf('warp');
    if (rows) {
      if (!cfgs.length) rows.innerHTML = emptyRow(5, '🜄 ' + _t('warp.head') + ' · ' + _t('k.empty'));
      else rows.innerHTML = cfgs.map(function (c) {
        var n = esc(c.name || '?');
        var eg = esc((c.egress && c.egress !== '-') ? c.egress : '–');
        return '<tr>'
          + '<td><code>' + n + '</code>' + (c.active ? ' 🐱' : '') + '</td>'
          + '<td class="mono">' + esc(c.endpoint || '—') + '</td>'
          + '<td class="mono">' + eg + '</td>'
          + '<td>' + badgeHtml((c.active || (c.egress && c.egress !== '-')) ? _t('status.ok') : _t('status.dead'),
              (c.active || (c.egress && c.egress !== '-')) ? 'ok' : 'err') + '</td>'
          + '<td>' + (c.active ? '' :
              '<button class="btn sm" data-act="warp-select" data-name2="' + esc(c.name || '') + '" title="' + esc(_t('k.set-active')) + '">' + esc(_t('btn.save')) + '</button> ')
          + '<button class="btn sm" data-act="warp-probe-one" data-name2="' + esc(c.name || '') + '" title="' + esc(_t('w.check-ru')) + '">🧪</button> '
          + '<button class="btn sm" data-act="warp-use">' + esc(_t('k.set-active')) + '</button> '
          + (c.name ? '<button class="btn sm danger" data-act="warp-remove-one" data-name2="' + esc(c.name) + '">🗑</button>' : '')
          + '</td></tr>';
      }).join('');
    }
    var wb = q('[data-act="warp-use"]', v);
    if (wb) {
      var onWarp = !!(V.S && V.S.vless_now === 'warp');
      wb.textContent = onWarp ? '✅ ' + _t('status.active') : '▶️ ' + _t('status.active');
      wb.title = w.loaded ? _t('w.proxy') : 'Сначала загрузите WARP-конфиг';
    }
    ensureInput('warp-file', { tab: 'warp', type: 'file' });
    ensureInput('warp-name', { tab: 'warp', placeholder: 'warp-config' });
  }
  function warpSelect(name) {
    if (!name) return toast(_t('inv.need'), false);
    toast(_t('w.mode') + ': ' + name + '...', true);
    postJSON('/api/warp/select', { name: String(name) }).then(function (j) {
      toast(j && j.ok ? (_t('status.active') + ': ' + (j.name || name)) : ('WARP: ' + ((j && (j.error || j.msg)) || _t('t.err-gen'))), !!(j && j.ok));
      if (j && j.configs) warpRender(j);
      loadState(true);
    });
  }
  function warpUse() {
    if (WARP_USE_BUSY) return;
    if (WARP_STATE && !WARP_STATE.loaded) {
      toast('WARP: конфиг не загружен — сначала загрузите его на этой вкладке', false, 8000);
      return;
    }
    WARP_USE_BUSY = true;
    toast(_t('w.mesh-exit') + ': WARP...', true);
    postJSON('/api/keys/active', { tag: 'warp', lane: 'lan' }).then(function (j) {
      WARP_USE_BUSY = false;
      var m = String((j && (j.msg || j.error)) || '');
      var human = {
        'warp config not loaded': _t('c.qr-na'),
        'tag not in outbounds': _t('w.mesh-none'),
        'write fail': _t('set.save-err'),
        'restart fail': _t('t.err-gen'),
        'network error': _t('t.err')
      };
      toast(j && j.ok ? (m.indexOf('already') >= 0 ? _t('status.active') + ' ✓' : _t('w.mesh-exit') + ' WARP')
        : (_t('t.err-gen') + ': ' + (human[m] || m)), !!(j && j.ok), 8000);
      loadState(true);
    }).catch(function () { WARP_USE_BUSY = false; toast(_t('t.err'), false); });
  }
  function warpProbeOne(name) {
    if (!name) {
      var cs = (WARP_STATE && WARP_STATE.configs) || [];
      var c = cs.filter(function (x) { return x.active; })[0] || cs[0];
      name = c ? c.name : '';
    }
    if (!name) return warpProbe();
    if (WARP_PROBE_BUSY) return toast(_t('svc.diag.running'), false);
    WARP_PROBE_BUSY = true;
    toast(_t('w.check-ru') + ': ' + name + '...', true);
    postJSON('/api/warp/probe', { name: String(name) }).then(function () {
      setTimeout(function () {
        getJSON('/api/warp').then(function (w) {
          warpRender(w || {});
          var cfg = ((w && w.configs) || []).filter(function (x) { return x.name === name; })[0];
          var ok = cfg && cfg.egress && cfg.egress !== '-';
          toast(ok ? (_t('status.ok') + ' · ' + name + ' · ' + cfg.egress) : (_t('t.err-gen') + ' · ' + name), !!ok);
          WARP_PROBE_BUSY = false;
          loadState(true);
        }).catch(function () { WARP_PROBE_BUSY = false; });
      }, 18000);
    }).catch(function () { WARP_PROBE_BUSY = false; });
  }
  function warpRemoveOne(name) {
    if (!name) return toast(_t('inv.need'), false);
    if (!window.confirm('WARP: ' + name + '?')) return;
    postJSON('/api/warp/remove', { name: String(name) }).then(function (j) {
      toast(j && j.ok ? (_t('btn.logout') + ': ' + name) : (_t('t.err-gen') + ': ' + name), !!(j && j.ok));
      if (j && j.configs) warpRender(j);
      loadState(true);
    });
  }
  function warpUpload() {
    var inp = $('warp-file');
    if (!inp) return toast(_t('t.err-gen'), false);
    inp.value = ''; inp.click();
  }
  function warpOnFile(ev) {
    var f = ev && ev.target && ev.target.files && ev.target.files[0];
    if (!f) return;
    if (f.size > 262144) return toast(_t('svc.backup.big'), false);
    var rd = new FileReader();
    rd.onload = function () {
      var nm = (($('warp-name') || {}).value || '').trim();
      postJSON('/api/warp/upload', { config: String(rd.result || ''), name: nm }).then(function (j) {
        toast(j && j.ok ? (_t('status.ok') + ': ' + (j.name || j.endpoint || '?')) : ('WARP: ' + ((j && j.error) || _t('t.err-gen'))), !!(j && j.ok));
        warpRender(j || {});
        loadState(true);
      });
    };
    rd.onerror = function () { toast(_t('t.err-gen'), false); };
    rd.readAsText(f);
  }
  function warpMode(mode) {
    toast(_t('dash.mode') + ': ' + mode + '...', true);
    postJSON('/api/warp/mode', { mode: String(mode || 'off') }).then(function (j) {
      toast(j && j.ok ? (_t('dash.mode') + ': ' + (j.mode || mode)) : ('WARP: ' + _t('t.err-gen')), !!(j && j.ok));
      warpRender(j || {});
      loadState(true);
    });
  }
  function warpProbe() {
    if (WARP_PROBE_BUSY) return toast(_t('svc.diag.running'), false);
    WARP_PROBE_BUSY = true;
    toast(_t('w.check-ru') + ': WARP...', true);
    postJSON('/api/warp/probe', {}).then(function () {
      setTimeout(function () {
        getJSON('/api/warp').then(function (w) {
          warpRender(w || {});
          var ok = w && w.egress && w.egress !== '-';
          toast(ok ? (_t('status.ok') + ': ' + w.egress) : ('WARP: ' + ((w && w.reason) || _t('t.err-gen'))), !!ok);
          WARP_PROBE_BUSY = false;
        }).catch(function () { WARP_PROBE_BUSY = false; });
      }, 18000);
    }).catch(function () { WARP_PROBE_BUSY = false; });
  }
  function warpClear() {
    if (!window.confirm('WARP?')) return;
    postJSON('/api/warp/clear', {}).then(function (j) {
      toast(j && j.ok ? _t('t.action-ok') : ('WARP: ' + ((j && j.error) || _t('t.err-gen'))), !!(j && j.ok));
      loadState(true);
    });
  }

  var MASQUE_FETCH_BUSY = false;
  function masqueRender(m) {
    m = m || {};
    var v = view('masque');
    if (!v) return;
    var cfgs = (m.configs && m.configs.length) ? m.configs : [];
    var cur = String(m.name || '');
    var cards = qa('.bento > .card', v);
    if (cards[0]) {
      q('.stat-value', cards[0]).textContent = m.enabled === false ? _t('status.stopped') : _t('status.online');
      q('.stat-sub', cards[0]).textContent = (cur || _t('k.empty')) + (m.uptime ? ' · ' + fmtTs(m.uptime) : '');
    }
    if (cards[1]) {
      q('.stat-value', cards[1]).textContent = mask(m.endpoint || '—', 24);
      q('.stat-sub', cards[1]).textContent = 'MASQUE / HTTP3';
    }
    if (cards[2]) {
      q('.stat-value', cards[2]).textContent = (m.egress && m.egress !== '-') ? m.egress : '–';
      q('.stat-sub', cards[2]).textContent = m.egress_ts ? fmtDate(m.egress_ts) : _t('check.idle');
    }
    var rows = bodyOf('masque');
    if (rows) {
      if (!cfgs.length) rows.innerHTML = emptyRow(4, _t('k.empty'));
      else rows.innerHTML = cfgs.map(function (c) {
        return '<tr><td><code>' + esc(c.name || '?') + '</code>' + (c.active ? ' 🐱' : '') + '</td>'
          + '<td class="mono">' + esc(c.endpoint || '—') + '</td>'
          + '<td>' + badgeHtml(c.active ? _t('status.active') : _t('status.ok'), c.active ? 'ok' : 'info') + '</td>'
          + '<td>' + (c.active ? '' :
              '<button class="btn sm" data-act="masque-select" data-name2="' + esc(c.name || '') + '">' + esc(_t('k.set-active')) + '</button> ')
          + '<button class="btn sm" data-act="masque-probe-one" data-name2="' + esc(c.name || '') + '">' + esc(_t('w.check-ru')) + '</button> '
          + '<button class="btn sm danger" data-act="masque-remove-one" data-name2="' + esc(c.name || '') + '">🗑</button>'
          + '</td></tr>';
      }).join('');
    }
    ensureInput('masque-file', { tab: 'masque', type: 'file' });
    ensureInput('masque-name', { tab: 'masque', placeholder: 'masque-config' });
  }
  function masqueUpload() { var i = $('masque-file'); if (i) { i.value = ''; i.click(); } }
  function masqueOnFile() {
    var f = ($('masque-file') || {}).files && $('masque-file').files[0];
    if (!f) return;
    if (f.size > 262144) return toast(_t('svc.backup.big'), false);
    var rd = new FileReader();
    rd.onload = function () {
      postJSON('/api/masque/upload', { config: String(rd.result || ''), name: (($('masque-name') || {}).value || '').trim() })
        .then(function (j) {
          if (j && j.configs) masqueRender(j);
          toast(j && j.ok ? _t('status.ok') : ('MASQUE: ' + ((j && j.error) || _t('t.err-gen'))), !!(j && j.ok));
        });
    };
    rd.readAsText(f);
  }
  function masqueFetch() {
    if (MASQUE_FETCH_BUSY) return toast(_t('svc.diag.running'), false);
    MASQUE_FETCH_BUSY = true;
    toast('MASQUE: ' + _t('svc.diag.running') + '…', true);
    postJSON('/api/masque/fetch', {}).then(function (j) {
      MASQUE_FETCH_BUSY = false;
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? ('MASQUE: ' + (j.egress || _t('status.ok'))) : ('MASQUE: ' + ((j && j.error) || _t('t.err-gen'))), !!(j && j.ok));
    }).catch(function () { MASQUE_FETCH_BUSY = false; });
  }
  function masqueCreate() {
    if (MASQUE_FETCH_BUSY) return toast(_t('svc.diag.running'), false);
    MASQUE_FETCH_BUSY = true;
    toast('MASQUE: ' + _t('svc.diag.running') + '…', true);
    postJSON('/api/masque/create', {}).then(function (j) {
      MASQUE_FETCH_BUSY = false;
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? ('MASQUE: ' + (j.egress || _t('status.ok'))) : ('MASQUE: ' + ((j && j.error) || _t('t.err-gen'))), !!(j && j.ok));
    }).catch(function () { MASQUE_FETCH_BUSY = false; });
  }
  function masqueSelect(name) {
    if (!name) return toast(_t('inv.need'), false);
    postJSON('/api/masque/select', { name: String(name) }).then(function (j) {
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? _t('status.ok') : ('MASQUE: ' + _t('t.err-gen')), !!(j && j.ok));
    });
  }
  function masqueApply() {
    postJSON('/api/masque/apply', {}).then(function (j) {
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? _t('t.action-ok') : ('MASQUE: ' + _t('t.err-gen')), !!(j && j.ok));
    });
  }
  function masqueProbeOne(name) {
    if (!name) {
      var cs = (V.S && V.S.masque && V.S.masque.configs) || [];
      var c = cs.filter(function (x) { return x.active; })[0] || cs[0];
      name = c ? c.name : '';
    }
    if (!name) return toast(_t('inv.need'), false);
    postJSON('/api/masque/probe', { name: String(name) }).then(function () {
      getJSON('/api/masque').then(function (m) {
        if (m && m.configs) masqueRender(m);
        var ok = m && m.egress && m.egress !== '-';
        toast(ok ? ('MASQUE · ' + m.egress) : ('MASQUE: ' + _t('t.err-gen')), !!ok);
      });
    });
  }
  function masqueRemoveOne(name) {
    if (!name) return toast(_t('inv.need'), false);
    postJSON('/api/masque/remove', { name: String(name) }).then(function (j) {
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? _t('t.action-ok') : ('MASQUE: ' + _t('t.err-gen')), !!(j && j.ok));
    });
  }
  function masqueClear() {
    postJSON('/api/masque/clear', {}).then(function (j) {
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? _t('t.action-ok') : ('MASQUE: ' + _t('t.err-gen')), !!(j && j.ok));
    });
  }
  function masqueToggle() {
    var next = !(V.S && (V.S.masque_enabled || (V.S.masque && V.S.masque.enabled)));
    postJSON('/api/masque/enable', { enabled: next }).then(function (j) {
      if (j && j.configs) masqueRender(j);
      toast(j && j.ok ? (next ? _t('status.enabled') : _t('status.disabled')) : ('MASQUE: ' + _t('t.err-gen')), !!(j && j.ok));
      loadState(true);
    });
  }

  /* ================= DEVICES / CONNECT ================= */
  function renderDevices(S) {
    var v = view('devices');
    if (!v) return;
    var dv = S.devices || {};
    var ds = (Array.isArray(dv) ? dv : Object.keys(dv).map(function (ip) {
      var d = dv[ip] || {}; d.ip = ip; return d;
    }));
    var first = q('.device', v);
    var box = first ? first.parentNode : q('div[style]', v);
    if (!box) return;
    if (!ds.length) { box.innerHTML = '<div class="card">' + esc(_t('d.empty')) + '</div>'; return; }
    var icons = ['💻', '📱', '🖥️', '📺', '🌐'];
    box.innerHTML = ds.map(function (d, i) {
      var up = d.on || d.status === 'online' || d.connected;
      return '<div class="device"><div class="device-icon">' + icons[i % icons.length] + '</div>'
        + '<div style="flex:1"><div class="device-name">' + esc(d.name || d.id || '—') + '</div>'
        + '<div class="device-meta">' + esc(d.ip || d.address || '—') + (d.conn ? ' · ' + esc(d.conn) : '')
        + (d.download ? ' · ↓' + esc(fmtB(d.download)) : '') + '</div></div>'
        + badgeHtml(up ? _t('status.online') : _t('status.off'), up ? 'ok' : 'warn') + '</div>';
    }).join('');
  }
  function renderConnect(S) {
    var v = view('connect');
    if (!v) return;
    var x = S.vless_ext || {};
    var inputs = qa('.field input', v);
    if (inputs[0]) inputs[0].value = x.port != null ? String(x.port) : '–';
    if (inputs[1]) inputs[1].value = (x.configured ? _t('status.enabled') : _t('status.disabled'))
      + (x.link ? ' · ' + _t('status.online') : '');
    if (inputs[2]) inputs[2].value = mask(x.uuid || '—', 18);
    var link = x.link || '';
    ensureInput('cx-link', { tab: 'connect', value: link });
    setVal('cx-link', link);
    var qr = q('.qr', v);
    if (qr) { if (!qrRender(qr, link)) { /* QR недоступен — текст ссылки остаётся в поле */ } }
  }
  function vlessToggle() {
    var x = (V.S && V.S.vless_ext) || {};
    postJSON('/api/vless/enable', { enabled: !x.enabled }).then(function (j) {
      toast(j && j.ok ? _t('status.enabled') : ('VLESS: ' + _t('t.err-gen')), !!(j && j.ok));
      loadState(true);
    });
  }
  function svcExport() {
    var fmt = 'v2rayn';
    getJSON('/api/export/client?format=' + encodeURIComponent(fmt)).then(function (j) {
      if (!j || !j.ok) { toast((j && j.error) || _t('t.err-gen'), false); return; }
      V.EXP = j;
      var blob = new Blob([String(j.content || '')], { type: 'text/plain;charset=utf-8' });
      downloadBlob(blob, 'aurora-client-' + fmt + (fmt === 'singbox' ? '.json' : fmt === 'clash' ? '.yaml' : '.txt'));
      toast(_t('svc.exp.ok'), true);
    });
  }
  function svcExportCopy() {
    if (!V.EXP || !V.EXP.content) { toast(_t('svc.exp.nothing'), false); return; }
    copyText(V.EXP.content);
    toast(_t('svc.exp.copied'), true);
  }

  /* ================= RU SEGMENT ================= */
  function renderRu(S) {
    var v = view('rusegment');
    if (!v) return;
    var ru = (S && S.rusegment) || V.RU || {};
    var boxes = qa('input[type="checkbox"]', v);
    var regions = S.regions || [];
    var picked = S.segment_regions || ['ru'];
    boxes.forEach(function (b, i) {
      var r = regions[i];
      if (r) {
        b.value = r.id;
        var lb = b.parentNode;
        if (lb && lb.lastChild) lb.lastChild.nodeValue = ' ' + (r.title || r.id) + ' ';
        b.checked = picked.indexOf(r.id) !== -1;
      }
    });
    var ta = q('textarea', v);
    if (ta) {
      var custom = S.segment_custom || (S.bypass_domains || []).join('\n');
      if (custom) ta.value = custom;
    }
    var badges = qa('.badge', v);
    var items = ru.results || [];
    var ok = items.filter(function (r) { return _ruOk(r); }).length;
    if (badges[0]) { badges[0].textContent = items.length ? (ok === items.length ? _t('ru.all') : _t('ru.partial')) : _t('check.idle'); badges[0].className = 'badge ' + (ok === items.length && items.length ? 'ok' : 'info'); }
    if (badges[1]) { badges[1].textContent = items.length ? (items.length + ' ' + _t('th.domain')) : '0 ' + _t('th.domain'); badges[1].className = 'badge info'; }
  }
  function renderRegions(S) { renderRu(S); }

  /* ================= TG-WS ================= */
  function loadTG() {
    getJSON('/api/tgws/status').then(function (j) {
      j = j || {};
      V.TG = j;
      var v = view('tgws');
      if (!v) return;
      var cards = qa('.bento > .card', v);
      if (cards[0]) {
        q('.stat-value', cards[0]).textContent = j.running ? _t('status.online') : _t('status.stopped');
        q('.stat-sub', cards[0]).textContent = ':' + fmtNum(j.port || 443);
      }
      if (cards[1]) {
        q('.stat-value', cards[1]).textContent = j.secret_ok ? mask(j.secret || '••••••••', 8) : '–';
        q('.stat-sub', cards[1]).textContent = j.secret_ok ? _t('c.secret-hint') : _t('status.noip');
      }
      if (cards[2]) {
        q('.stat-value', cards[2]).textContent = fmtNum(j.conns != null ? j.conns : (j.clients || 0));
        q('.stat-sub', cards[2]).textContent = _t('dev.conn');
      }
      if (cards[3]) {
        q('.stat-value', cards[3]).textContent = ':' + fmtNum(j.port || 443);
        q('.stat-sub', cards[3]).textContent = 'TLS · WS';
      }
      var link = j.link || '';
      var allCards = qa('.card', v);
      var lastCard = allCards[allCards.length - 1];
      var lb = lastCard && q('.mono', lastCard);
      if (lb) lb.textContent = link || _t('c.qr-na');
      ensureInput('tg-link', { tab: 'tgws', value: link });
      setVal('tg-link', link);
      ensureInput('tg-secret', { tab: 'tgws', value: j.secret || '' });
      setVal('tg-secret', j.secret || '');
      var btn = qa('button', v).filter(function (b) { return b.getAttribute('data-act') === 'tg-toggle'; })[0];
      if (btn) btn.textContent = j.enabled === false ? '▶ ' + _t('status.enabled') : '⏹ ' + _t('status.disabled');
    }).catch(function () { toast(_t('t.err'), false); });
  }
  function tgRestart() {
    postJSON('/api/tgws/restart', {}).then(function (j) {
      toast(j && j.ok ? _t('tg.restarted') : ((j && j.error) || _t('tg.restart-err')), !!(j && j.ok));
      setTimeout(loadTG, 1500);
    });
  }
  function tgToggle() {
    var next = !(V.TG && V.TG.enabled === false);
    postJSON('/api/tgws/enable', { enabled: next }).then(function (j) {
      toast(j && j.ok ? (next ? _t('status.enabled') : _t('status.disabled')) : ('TG-WS: ' + _t('t.err-gen')), !!(j && j.ok));
      loadTG();
      loadState(true);
    });
  }
  function tgCopy(which) {
    var src = which === 'secret' ? $('tg-secret') : $('tg-link');
    copyText(src && (which === 'secret' ? src.value : src.value));
  }

  /* ================= MESH ================= */
  function loadMesh() {
    getJSON('/api/mesh').then(function (j) {
      if (!j) return;
      V.MESH = j;
      renderMesh(j);
    });
  }
  function renderMesh(j) {
    var nodes = (j.nodes || []).slice();
    var hub = nodes.filter(function (n) { return n.role === 'hub' || n.id === 'hub' || n.self; })[0];
    var vj = view('mesh-join');
    if (vj) {
      var code = q('.card .mono', vj);
      if (code) code.textContent = j.invite || ((hub && (hub.id || hub.name)) || '—');
      var rows = bodyOf('mesh-join');
      if (rows) {
        rows.innerHTML = nodes.length ? nodes.map(function (n) {
          var on = n.status === 'online' || n.on || n.ok === true;
          return '<tr><td>' + esc(n.name || n.id || '—') + '</td>'
            + '<td class="mono">' + esc(n.host || n.address || n.ip || '—') + '</td>'
            + '<td>' + esc(n.role || _t('mesh.member')) + '</td>'
            + '<td class="mono">' + (n.ping_ms ? Math.round(n.ping_ms) + ' мс' : '–') + '</td>'
            + '<td>' + badgeHtml(on ? _t('status.online') : _t('status.off'), on ? 'ok' : 'warn')
            + ' <button class="btn sm ghost" data-act="nav" data-tab="mesh-routes">🧭</button></td></tr>';
        }).join('') : emptyRow(5, _t('mesh.no-nodes'));
      }
    }
    var vt = view('mesh-topo');
    if (vt) {
      var svg = q('svg', vt);
      if (svg) {
        var cx = 350, cy = 190, R = 145;
        var others = nodes.filter(function (n) { return !(n.role === 'hub' || n.id === 'hub' || n.self); }).slice(0, 8);
        var h = '<defs><linearGradient id="gNode" x1="0" y1="0" x2="1" y2="1">'
          + '<stop offset="0%" stop-color="#6366f1"/><stop offset="50%" stop-color="#a855f7"/>'
          + '<stop offset="100%" stop-color="#ec4899"/></linearGradient></defs>';
        others.forEach(function (n, i) {
          var a = -Math.PI / 2 + (i / Math.max(others.length, 1)) * 2 * Math.PI;
          var x = cx + R * Math.cos(a), y = cy + R * Math.sin(a);
          var on = n.status === 'online' || n.on || n.ok === true;
          h += '<line x1="' + cx + '" y1="' + cy + '" x2="' + x.toFixed(1) + '" y2="' + y.toFixed(1)
            + '" stroke="#e4e4e9" stroke-width="2"/>';
          h += '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="26" fill="#fff" stroke="'
            + (on ? '#10b981' : '#f59e0b') + '" stroke-width="1.5"/>';
          h += '<text x="' + x.toFixed(1) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="middle" font-size="10" fill="#0e0e11">'
            + esc((n.name || n.id || _t('mesh.node')).substr(0, 12)) + '</text>';
        });
        h += '<circle cx="' + cx + '" cy="' + cy + '" r="34" fill="url(#gNode)"/>';
        h += '<text x="' + cx + '" y="' + (cy + 4) + '" text-anchor="middle" fill="#fff" font-size="11" font-weight="700">THIS</text>';
        svg.innerHTML = h;
      }
      var legend = qa('.card + div span', vt);
      var onCount = nodes.filter(function (n) { return n.status === 'online' || n.on || n.ok === true; }).length;
      // Легенда: всегда пересоздаём содержимое — последний узел может быть
      // элементом-точкой без текстового потомка (старый код падал тут).
      function paintLegend(el, text, color) {
        el.textContent = '';
        var dot = document.createElement('i');
        dot.className = 'mesh-dot';
        dot.style.cssText = 'display:inline-block;width:8px;height:8px;border-radius:50%;'
          + 'background:' + color + ';margin-right:6px';
        el.appendChild(dot);
        el.appendChild(document.createTextNode(text));
      }
      if (legend[0]) paintLegend(legend[0], _t('status.online') + ' · ' + onCount, 'var(--success)');
      if (legend[1]) paintLegend(legend[1], _t('status.off') + ' · ' + (nodes.length - onCount), 'var(--warn)');
    }
    var wr = view('mesh-routes');
    if (wr) {
      var rows2 = bodyOf('mesh-routes');
      if (rows2) {
        var rr = (V.ROUTES && V.ROUTES.rows) || [];
        rows2.innerHTML = rr.length ? rr.map(function (r, i) {
          return '<tr><td><code>' + esc(r.what || r.match || '—') + '</code></td>'
            + '<td class="mono">' + esc(r.target || r.tag || '—') + '</td>'
            + '<td class="mono">' + esc(String(r.priority != null ? r.priority : (i + 1) * 10)) + '</td>'
            + '<td></td></tr>';
        }).join('') : emptyRow(4, _t('routes.empty'));
        qa('tr', rows2).forEach(function (tr, i) {
          if (!rr[i]) return;
          var del = mkBtn('toast', _t('btn.logout'), 'danger', { 'data-msg': _t('t.action-ok') });
          del.addEventListener('click', function () {
            var rows = ((V.ROUTES && V.ROUTES.rows) || []).slice();
            rows.splice(i, 1);
            postJSON('/api/routes/custom/save', { routes: rows }).then(function (res) {
              toast(res && res.ok ? _t('set.saved') : _t('set.save-err'), !!(res && res.ok));
              loadRoutes();
            });
          });
          tr.lastElementChild.appendChild(del);
        });
      }
    }
    ensureInput('mesh-invite', { tab: 'mesh-join', placeholder: 'aurora://invite?…' });
    ensureInput('meshid', { tab: 'mesh-join', value: j.invite || '' });
  }
  function loadRoutes() {
    getJSON('/api/routes').then(function (j) {
      V.ROUTES = j || {};
      renderMesh(V.MESH || { nodes: [] });
      var v = view('mesh-routes');
      if (!v) return;
      var inputs = qa('.field input, .field select', v);
      if (inputs[0]) inputs[0].placeholder = _t('mrt.hint');
    });
  }
  function meshJoin() {
    var v = ($('mesh-invite') || {}).value || '';
    v = v.trim();
    if (!v) { toast(_t('inv.need'), false); return; }
    if (v.indexOf('aurora://') !== 0) { toast(_t('inv.bad'), false); return; }
    postJSON('/api/mesh/join', { invite: v, name: '', region: '' }).then(function (j) {
      toast(j && j.ok ? _t('inv.add-ok') : ((j && j.error) || _t('inv.add-err')), !!(j && j.ok));
      loadMesh(); loadState(true);
    });
  }
  function meshLeave() {
    var nodes = (V.MESH && V.MESH.nodes) || [];
    var others = nodes.filter(function (n) { return !(n.role === 'hub' || n.id === 'hub' || n.self); });
    if (!others.length) { toast(_t('inv.leave-none'), false); return; }
    var done = 0, fail = 0;
    others.forEach(function (n) {
      postJSON('/api/mesh/node/remove', { id: n.id }).then(function (j) {
        if (j && j.ok) done++; else fail++;
        if (done + fail === others.length) {
          toast(done ? _t('inv.leave-ok') : _t('inv.leave-err'), !!done);
          loadMesh();
        }
      });
    });
  }
  function meshRegen() {
    postJSON('/api/mesh/regenerate', {}).then(function (j) {
      toast(j && j.ok ? _t('inv.regen-ok') : ((j && (j.error || j.invite)) || _t('inv.regen-err')), !!(j && j.ok));
      loadMesh();
    });
  }
  function meshRefresh() { loadMesh(); loadRoutes(); toast(_t('inv.topology'), true); }
  function inviteCopy() {
    var v = $('meshid') && $('meshid').value || (V.MESH && V.MESH.invite) || '';
    if (!v) { toast(_t('inv.empty'), false); return; }
    copyText(v);
    toast(_t('inv.copy-ok'), true);
  }
  function routesSave() {
    var v = view('mesh-routes');
    var inputs = qa('.field input, .field select', v || document);
    var what = inputs[0] ? inputs[0].value.trim() : '';
    var via = inputs[1] ? inputs[1].value : 'direct';
    if (!what) { toast(_t('inv.need'), false); return; }
    var rows = ((V.ROUTES && V.ROUTES.rows) || []).slice();
    rows.push({ what: what, target: via, kind: 'static', status: 'active' });
    postJSON('/api/routes/custom/save', { routes: rows }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.ok) { V.ROUTES = j; loadRoutes(); }
    });
  }

  /* ================= UPDATE / VERSIONS ================= */
  function paintUpdate(j) {
    j = j || {};
    if (j) V.UPD = j;
    var avail = !!(j.update === true || (j.latest && j.current && j.latest !== j.current));
    var s = j.state || '';
    var stateText = _t('upd.cur');
    var stateCls = 'grad';
    if (s === 'error') { stateText = _t('upd.err'); stateCls = 'err'; }
    else if (s === 'applying' || s === 'checking') { stateText = _t('upd.now'); stateCls = 'warn'; }
    else if (avail) { stateText = _t('upd.avail'); stateCls = 'grad'; }
    var msgText = j.msg || (s === 'error' ? _t('upd.err-hint') : (avail ? _t('upd.msg-avail') : _t('upd.msg-cur')));
    var v = view('update');
    if (v) {
      var vs = qa('.stat-value.mono', v);
      if (vs[0]) vs[0].textContent = j.current || '2.0.0';
      if (vs[1]) vs[1].textContent = j.latest || j.current || '2.0.0';
      var b = q('.badge.grad', v);
      if (b) { b.textContent = stateText; b.className = 'badge ' + stateCls; }
      var pr = q('.progress > div', v);
      if (pr) pr.style.width = (s === 'applying' ? '45%' : '100%');
      var cards = qa('.bento > .card', v);
      if (cards[0]) {
        var fp = q('.mono', cards[0]);
        if (fp) fp.textContent = j.fingerprint ? ('SHA256: ' + j.fingerprint) : (_t('check.idle'));
      }
      if (cards[1]) {
        var st = q('div[style*="font-weight"]', cards[1]) || q('.stat-sub', cards[1]).previousElementSibling;
        if (st) { st.textContent = s === 'error' ? _t('upd.err') : (s === 'checking' ? _t('svc.diag.running') : _t('upd.checked')); }
        var sb = q('.stat-sub', cards[1]);
        if (sb) sb.textContent = j.ts ? fmtDate(j.ts) : _t('check.idle');
      }
    }
    var hv = view('dashboard');
    if (hv) {
      var dots = qa('.sp .dot', document);
      if (dots[0]) dots[0].className = 'dot ' + (avail ? 'mesh' : 'on');
    }
  }
  function loadUpdate() {
    getJSON('/api/update/status').then(function (j) { paintUpdate(j || {}); })
      .catch(function () { toast(_t('upd.check-err'), false); });
  }
  function loadVersions() {
    getJSON('/api/versions').then(function (j) {
      j = j || {};
      V.VERS = j;
      var box = q('.timeline', view('versions') || document);
      if (!box) return;
      var arr = j.versions || [];
      box.innerHTML = arr.slice(0, 12).map(function (x) {
        return '<div class="tl-item"><div class="tl-date">' + esc(x.date || '—') + '</div>'
          + '<div class="tl-content"><h3>v' + esc(x.v || '') + (x.v === j.current ? ' ' + badgeHtml(_t('ver.current'), 'grad') : '') + '</h3>'
          + '<div class="tl-name">' + esc(x.name || '') + '</div>'
          + (x.desc ? '<ul><li>' + esc(x.desc) + '</li></ul>' : '') + '</div></div>';
      }).join('') || '<div class="empty">' + esc(_t('log.empty')) + '</div>';
    });
  }
  function checkUpdate() {
    postJSON('/api/update/check', {}).then(function (j) {
      toast(j && j.ok ? _t('upd.run-ok') : ((j && j.error) || _t('upd.check-err')), !!(j && j.ok));
      setTimeout(loadUpdate, 2000);
    });
  }
  function startUpdate() {
    postJSON('/api/update/apply', {}).then(function (j) {
      toast((j && j.msg) ? j.msg : ((j && j.ok) ? _t('upd.apply-ok') : ((j && j.error) || _t('upd.apply-err'))), !!(j && j.ok));
      setTimeout(function () { getJSON('/api/update/status').then(loadUpdate); }, 2500);
    });
  }
  function updSave() { toast(_t('upd.admin'), true); }

  /* ================= SERVICE ================= */
  function loadService() {
    Promise.all([getJSON('/api/diag'), getJSON('/api/speed'), getJSON('/api/autocheck'),
      getJSON('/api/failover'), getJSON('/api/notify'), getJSON('/api/autobackup')])
      .then(function (a) {
        renderDiag(a[0] || {}); renderSpeed(a[1] || {}); renderAuto(a[2] || {});
        renderFailover(a[3] || {}); renderNotify(a[4] || {}); renderAbackup(a[5] || {});
      }).catch(function () { toast(_t('t.err'), false); });
  }
  function serviceCard(i) {
    var v = view('service');
    return v ? qa('.bento > .card', v)[i] : null;
  }
  function serviceSwitch(i, on) {
    var c = serviceCard(i);
    if (!c) return;
    var s = q('.switch', c);
    if (s) { s.classList.toggle('on', !!on); s.setAttribute('aria-checked', on ? 'true' : 'false'); }
  }
  function serviceSwitchOn(i) {
    var c = serviceCard(i);
    var s = c && q('.switch', c);
    return !!(s && s.classList.contains('on'));
  }
  function renderDiag(j) {
    var c = serviceCard(0);
    if (!c) return;
    var rows = j.results || [];
    q('.stat-sub', c).textContent = j.ts ? (fmtDate(j.ts) + ' · ' + (j.ok ? _t('svc.diag.ok') : _t('svc.diag.bad'))) : _t('svc.diag.empty');
  }
  function renderSpeed(j) { /* скорость показываем в той же карточке диагностики */ }
  function renderAuto(j) {
    var c = serviceCard(1);
    if (!c) return;
    serviceSwitch(1, j.enabled);
    q('.stat-sub', c).textContent = (j.enabled ? _t('status.enabled') : _t('status.disabled'))
      + (j.next_ts ? ' · ' + fmtDate(j.next_ts) : '');
  }
  function renderFailover(j) {
    var c = serviceCard(2);
    if (!c) return;
    serviceSwitch(2, j.enabled);
    q('.stat-sub', c).textContent = (j.held ? _t('svc.fo.held') + ' · ' : '')
      + (j.enabled ? _t('status.enabled') : _t('status.disabled'));
  }
  function renderNotify(j) {
    var c = serviceCard(3);
    if (!c) return;
    serviceSwitch(3, j.enabled);
    q('.stat-sub', c).textContent = j.configured ? (j.enabled ? _t('status.enabled') : _t('status.disabled')) : _t('svc.nt.unconf');
  }
  function renderAbackup(j) {
    var c = serviceCard(4);
    if (!c) return;
    serviceSwitch(4, j.enabled);
    q('.stat-sub', c).textContent = (j.enabled ? _t('status.enabled') : _t('status.disabled'))
      + (j.next_ts ? ' · ' + fmtDate(j.next_ts) : '');
  }
  function svcDiagRun() {
    postJSON('/api/diag/run', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.diag.running') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
      loadService();
    });
  }
  function svcSpeedRun() {
    postJSON('/api/speed/run', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.speed.run') + '…' : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
      loadService();
    });
  }
  function svcAutoSave() {
    postJSON('/api/autocheck/save', { enabled: serviceSwitchOn(1), interval_min: 30 }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.autocheck) renderAuto(j.autocheck);
    });
  }
  function svcAutoRun() {
    postJSON('/api/autocheck/run', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.auto.run') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
      loadService();
    });
  }
  function svcBackupPick() { var i = $('svc-backup-file'); if (i) { i.value = ''; i.click(); } }
  function svcBackupPicked() {
    var i = $('svc-backup-file');
    var f = i && i.files && i.files[0];
    if (f) V.BACKUP_FILE = f;
  }
  function backupPass() {
    var i = ensureInput('svc-backup-pass', { tab: 'service', placeholder: _t('svc.backup.pass-ph') });
    return (i.value || '').trim();
  }
  function svcBackupExport() {
    var p = backupPass();
    if (p.length < 8) { toast(_t('svc.backup.pass-err'), false); return; }
    downloadJson('/api/backup/export', { password: p }, 'aurora-backup.zip');
  }
  function svcBackupImport() {
    var f = V.BACKUP_FILE || (($('svc-backup-file') || {}).files || [])[0];
    if (!f) { toast(_t('svc.backup.no-file'), false); return; }
    if (f.size > 8 * 1024 * 1024) { toast(_t('svc.backup.big'), false); return; }
    var p = backupPass();
    if (p.length < 8) { toast(_t('svc.backup.pass-err'), false); return; }
    var rd = new FileReader();
    rd.onload = function () {
      var res = String(rd.result || '');
      var comma = res.indexOf(',');
      var b64 = (comma >= 0 ? res.slice(comma + 1) : res).replace(/\s+/g, '');
      postJSON('/api/backup/import', { password: p, data: b64 }).then(function (j) {
        toast(j && j.ok ? _t('svc.backup.import-ok') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
        if (j && j.ok) loadState(true);
      });
    };
    rd.readAsDataURL(f);
  }
  function svcFailoverSave() {
    postJSON('/api/failover/save', { enabled: serviceSwitchOn(2), interval_s: 60 }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.failover) renderFailover(j.failover);
    });
  }
  function svcFailoverRun() {
    postJSON('/api/failover/run', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.fo.run') : ((j && j.error) || (j && j.msg) || _t('t.err-gen')), !!(j && j.ok));
      loadService();
    });
  }
  function svcNotifySave() {
    postJSON('/api/notify/save', { enabled: serviceSwitchOn(3) }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.notify) renderNotify(j.notify);
    });
  }
  function svcNotifyTest() {
    postJSON('/api/notify/test', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.nt.test-ok') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
    });
  }
  function svcAbackupSave() {
    postJSON('/api/autobackup/save', { enabled: serviceSwitchOn(4), interval_h: 24, keep: 7 }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.autobackup) renderAbackup(j.autobackup);
    });
  }
  function svcAbackupRun() {
    postJSON('/api/autobackup/run', {}).then(function (j) {
      toast(j && j.ok ? _t('svc.backup.export-ok') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
      loadService();
    });
  }
  function svcAbackupDownload() {
    var j = V.S && V.S.autobackup;
    var files = (j && j.files) || [];
    var name = files.length ? (files[0].name || files[0]) : 'aurora-autobackup.zip';
    downloadJson('/api/autobackup/download', { name: name }, name);
  }

  /* ================= SETTINGS / SECURITY ================= */
  function loadSettings() {
    getJSON('/api/settings').then(function (j) {
      j = j || {};
      var s = j.settings || {};
      V.SET = s;
      var v = view('settings');
      if (!v) return;
      var inputs = qa('.field input', v);
      if (inputs[0]) inputs[0].value = s.server_name || (V.S && V.S.server_name) || '';
      if (inputs[1]) inputs[1].value = (V.S && V.S.ui_port) || 8890;
      if (inputs[2]) inputs[2].value = (V.S && V.S.xray_port) || 1080;
      if (inputs[3]) inputs[3].value = (V.S && V.S.vless_ext && V.S.vless_ext.port) || 8443;
      var sel = q('.field select', v);
      if (sel) sel.value = (V.S && V.S.lan_only) ? _t('c.on') : _t('c.off');
      if (inputs[4]) inputs[4].value = (V.S && V.S.rate_limit) ? '120 req/min' : '0';
      var sw = qa('.switch', v);
      if (sw[0]) { sw[0].classList.toggle('on', !!(V.S && V.S.block_scanners)); sw[0].setAttribute('aria-checked', sw[0].classList.contains('on') ? 'true' : 'false'); }
      if (sw[1]) { sw[1].classList.toggle('on', !!((V.SEC && V.SEC.twofa) || false)); sw[1].setAttribute('aria-checked', sw[1].classList.contains('on') ? 'true' : 'false'); }
      if (sw[2]) { sw[2].classList.toggle('on', V.S ? V.S.show_mesh !== false : false); sw[2].setAttribute('aria-checked', sw[2].classList.contains('on') ? 'true' : 'false'); }
      if (sw[3]) { sw[3].classList.toggle('on', s.auto_refresh !== false); sw[3].setAttribute('aria-checked', sw[3].classList.contains('on') ? 'true' : 'false'); }
    }).catch(function () { toast(_t('t.err'), false); });
  }
  function settingsSave() {
    var v = view('settings');
    var inputs = v ? qa('.field input', v) : [];
    var nm = inputs[0] ? inputs[0].value.trim() : '';
    var sw = v ? qa('.switch', v) : [];
    var auto = sw[3] ? sw[3].classList.contains('on') : false;
    postJSON('/api/settings/save', { server_name: nm, auto_refresh: auto }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (sw[0]) postJSON('/api/security/access', { block_scanners: sw[0].classList.contains('on') });
      loadState(true);
    });
  }
  function loadSecurity() {
    Promise.all([getJSON('/api/security'), getJSON('/api/security/status')]).then(function (a) {
      var j = a[0] || {}, st = a[1] || {};
      V.SEC = j;
      var v = view('security');
      if (!v) return;
      var cards = qa('.bento > .card', v);
      var tok = localTrusted() ? (st.token || j.token || (secTok() ? '••••••••' : '—')) : '••••••••••••••••';
      if (cards[0]) {
        var box = q('.mono', cards[0]);
        if (box) box.textContent = tok || '—';
      }
      if (cards[1]) {
        var pin = q('.mono', cards[1]);
        if (pin) pin.textContent = j.twofa ? (localTrusted() ? '••••••' : '••••') : '—';
      }
      if (cards[2]) {
        var uid = q('.mono', cards[2]);
        if (uid) uid.textContent = mask(j.pbk || (V.S && V.S.vless_ext && V.S.vless_ext.uuid) || '—', 18);
      }
      if (cards[3]) {
        var sess = q('.stat-sub', cards[3]);
        if (sess) sess.textContent = 'SID: ' + esc(mask(j.sid || '—', 6)) + ' · ACCESS: '
          + esc((j.access && j.access.lan_only) ? 'local' : 'lan') + ' · ' + (localTrusted() ? _t('status.online') : _t('status.off'));
      }
      ensureInput('sec-pin', { tab: 'security', placeholder: 'PIN', hidden: false, parent: '.bento > .card:nth-child(2)' });
      ensureInput('sec-token', { tab: 'security', placeholder: _t('sec.tok-ph'), hidden: false, parent: '.bento > .card:nth-child(1)' });
    }).catch(function () { toast(_t('t.err'), false); });
  }
  function secErr(j, fallback) {
    var e = (j && (j.error || j.msg)) || fallback || _t('t.err-gen');
    if (/401|403|token|токен|unauthorized/i.test(String(e))) return _t('sec.tok-hint') + ' (' + e + ')';
    return String(e);
  }
  function secLogin() {
    var v = ($('sec-token') || {}).value || '';
    v = v.trim() || secTok();
    if (!v) { toast(_t('sec.need-token'), false); return; }
    var pin = (($('sec-pin') || {}).value || '').trim();
    try {
      if (pin) sessionStorage.setItem(LS.tfa, pin); else sessionStorage.removeItem(LS.tfa);
    } catch (e) { }
    localStorage.setItem(LS.sec, v);
    postJSON('/api/update/check', {}).then(function (j) {
      if (j && j.ok !== false) {
        toast(_t('sec.accept'), true);
        setVal('sec-token', '');
        loadSecurity();
      } else {
        localStorage.removeItem(LS.sec);
        try { sessionStorage.removeItem(LS.tfa); } catch (e) { }
        toast((j && j.error) || _t('sec.reject'), false);
      }
    });
  }
  function secTwofaEnable() {
    var pin = (($('sec-pin') || {}).value || '').trim();
    if (!pin) { toast(_t('inv.need'), false); return; }
    postJSON('/api/security/twofa', { pin: pin }).then(function (j) {
      if (j && j.ok) {
        try { sessionStorage.setItem(LS.tfa, pin); } catch (e) { }
        setVal('sec-pin', '');
        toast((j.msg || _t('sec.2fa-on')), true);
        loadSecurity();
      } else toast(secErr(j, _t('sec.2fa-on')), false);
    });
  }
  function secTwofaDisable() {
    postJSON('/api/security/twofa', { pin: '' }).then(function (j) {
      if (j && j.ok) {
        try { sessionStorage.removeItem(LS.tfa); } catch (e) { }
        toast((j.msg || _t('sec.2fa-off')), true);
        loadSecurity();
      } else toast(secErr(j, _t('sec.2fa-off')), false);
    });
  }
  function secLogout() {
    localStorage.removeItem(LS.sec);
    try { sessionStorage.removeItem(LS.tfa); sessionStorage.removeItem('aurora_token'); } catch (e) { }
    toast(_t('sec.logout'), true);
    loadSecurity();
  }
  function secRotate() {
    postJSON('/api/security/rotate', {}).then(function (j) {
      if (j && j.ok && j.token) {
        if (localTrusted()) {
          localStorage.setItem(LS.sec, j.token);
          var card = q('.bento > .card', view('security') || document);
          var box = card && q('.mono', card);
          if (box) box.textContent = j.token;
        }
      }
      toast(j && j.ok ? _t('sec.rotate-ok') : ((j && j.error) || _t('sec.rotate-na')), !!(j && j.ok));
      loadSecurity();
    });
  }

  /* ================= LOGS ================= */
  function loadLog() {
    getJSON('/api/log').then(function (j) {
      j = j || {};
      var lines = j.lines || [];
      var box = q('.log', view('logs') || document);
      if (box) {
        V.LOG_LINES = lines;
        renderLog(lines, V.LOG_FILTER || '');
      }
    }).catch(function () {
      toast(_t('log.err'), false);
      var b = q('.log', view('logs') || document);
      if (b) b.textContent = _t('log.err');
    });
  }
  function renderLog(lines, filter) {
    var box = q('.log', view('logs') || document);
    if (!box) return;
    var f = (filter || '').toLowerCase();
    var shown = f ? lines.filter(function (l) { return String(l).toLowerCase().indexOf(f) !== -1; }) : lines;
    box.innerHTML = shown.length ? shown.map(function (l) {
      var s = String(l);
      var m = /^(\S+)\s+(INFO|WARN|ERROR|DEBUG)\s*(.*)$/i.exec(s);
      if (!m) return esc(s);
      var k = m[2].toLowerCase() === 'error' ? 'err' : m[2].toLowerCase() === 'warn' ? 'warn' : 'info';
      return '<span class="ts">' + esc(m[1]) + '</span> <span class="lvl-' + k + '">' + esc(m[2]) + '</span> ' + esc(m[3]);
    }).join('\n') : f ? _t('log.empty') : _t('log.empty');
    box.scrollTop = box.scrollHeight;
  }

  /* ================= FLAGS ================= */
  function applyFlags(S) {
    var meshOn = S.show_mesh !== false;
    qa('.subnav-item').forEach(function (b) {
      var t = b.getAttribute('data-t') || '';
      if (t.indexOf('mesh') === 0) b.style.display = meshOn ? '' : 'none';
    });
    qa('.group-tab').forEach(function (b) {
      if (b.getAttribute('data-g') === 'mesh') b.style.display = meshOn ? '' : 'none';
    });
    if (!meshOn && (CFG.tab || '').indexOf('mesh') === 0) navTo('dashboard');
  }

  /* ================= SETUP WIZARD (7 steps) ================= */
  var SETUP = { step: 0, values: {}, shown: false };
  var SETUP_FIELDS = {
    0: [['setup-theme', 'select', [['light', 'Light'], ['dark', 'Dark']]]],
    1: [['setup-name', 'text', null]],
    2: [['setup-password', 'password', null]],
    3: [['setup-pin', 'text', null]],
    4: [['setup-lan', 'checkbox', null], ['setup-scanners', 'checkbox', null], ['setup-rate', 'checkbox', null]],
    5: [['setup-ui-port', 'text', null], ['setup-xray-port', 'text', null],
        ['setup-xray-api-port', 'text', null], ['setup-tgws-port', 'text', null]],
    6: [['setup-token', 'text', null], ['setup-warp-off', 'radio', null],
        ['setup-warp-wg', 'radio', null], ['setup-warp-masque', 'radio', null]]
  };
  var SETUP_LABELS = {
    'setup-theme': 'Тема', 'setup-name': 'Имя сервера', 'setup-password': 'Пароль панели',
    'setup-pin': 'PIN 2FA (6 цифр)', 'setup-lan': 'LAN-only', 'setup-scanners': 'Блокировать сканеры',
    'setup-rate': 'Rate-limit', 'setup-ui-port': 'UI-порт', 'setup-xray-port': 'Xray-порт',
    'setup-xray-api-port': 'Xray API-порт', 'setup-tgws-port': 'TG-WS-порт',
    'setup-token': 'Setup-токен', 'setup-warp-off': 'WARP: выключен',
    'setup-warp-wg': 'WARP: WireGuard', 'setup-warp-masque': 'WARP: MASQUE'
  };
  function setupError(message) {
    put('setup-error', message || '');
    var e = $('setup-error');
    if (e) e.style.display = message ? '' : 'none';
  }
  function setupPort(key, value) {
    var base = (SETUP.prefill && SETUP.prefill[key]) || '';
    if (!value || String(value) === String(base)) return '';
    return Number(value);
  }
  function setupStored(id) {
    var e = $(id);
    if (!e) return (SETUP.values[id] != null ? SETUP.values[id] : '');
    return e.type === 'checkbox' ? e.checked : e.value;
  }
  function setupCollect() {
    (SETUP_FIELDS[SETUP.step] || []).forEach(function (f) {
      var e = $(f[0]);
      if (e) SETUP.values[f[0]] = e.type === 'checkbox' ? e.checked : e.value;
    });
    var tr = document.querySelector('input[name="setup-warp"]:checked');
    if (tr) SETUP.values.warp_transport = tr.value;
  }
  function setupRead() {
    var lang = $('setup-lang');
    var warp = (document.querySelector('input[name="setup-warp"]:checked') || {}).value
      || SETUP.values.warp_transport || 'off';
    return {
      lang: (lang && lang.value) || langNow(),
      theme: String(setupStored('setup-theme') || ''),
      name: String(setupStored('setup-name') || '').trim(),
      password: String(setupStored('setup-password') || ''),
      pin: String(setupStored('setup-pin') || '').trim(),
      lan_only: !!setupStored('setup-lan'),
      block_scanners: !!setupStored('setup-scanners'),
      rate_limit: !!setupStored('setup-rate'),
      ui_port: String(setupStored('setup-ui-port') || '').trim(),
      xray_port: String(setupStored('setup-xray-port') || '').trim(),
      xray_api_port: String(setupStored('setup-xray-api-port') || '').trim(),
      tgws_port: String(setupStored('setup-tgws-port') || '').trim(),
      setup_token: String(setupStored('setup-token') || '').trim(),
      warp_transport: warp
    };
  }
  function setupValidate(all) {
    var d = setupRead();
    if (all || SETUP.step === 0) {
      if (!d.theme) return _t('inv.need');
    }
    if ((all || SETUP.step === 1) && (!d.name || d.name.length > 80)) return _t('inv.need');
    if ((all || SETUP.step === 2) && (d.password.length < 12 || d.password.length > 256 || /\s/.test(d.password))) return _t('inv.bad');
    if ((all || SETUP.step === 3) && !/^[0-9]{6}$/.test(d.pin)) return _t('inv.bad');
    if (all || SETUP.step === 5) {
      var used = {};
      var fields = [['ui_port', 'UI'], ['xray_port', 'Xray'], ['xray_api_port', 'Xray API'], ['tgws_port', 'TG-WS']];
      for (var i = 0; i < fields.length; i++) {
        var raw = d[fields[i][0]];
        if (raw === '') continue;
        var n = Number(raw);
        if (!isFinite(n) || Math.floor(n) !== n || n < 1 || n > 65535) return fields[i][1] + ': 1–65535';
        if (used[n]) return _t('inv.bad');
        used[n] = true;
      }
    }
    return '';
  }
  function setupRender() {
    var step = SETUP.step;
    put('setup-progress', (step + 1) + '/7');
    var body = $('setup-body');
    if (!body) return;
    body.innerHTML = '';
    var wrap = document.createElement('div');
    wrap.setAttribute('data-setup-step', String(step));
    body.appendChild(wrap);
    (SETUP_FIELDS[step] || []).forEach(function (f) {
      var id = f[0], type = f[1], options = f[2];
      var row = document.createElement('label');
      row.style.cssText = 'display:flex;align-items:center;gap:12px;padding:10px 0;font-size:14px';
      var title = document.createElement('span');
      title.textContent = SETUP_LABELS[id] || id;
      title.style.minWidth = '170px';
      row.appendChild(title);
      var input;
      if (type === 'select') {
        input = document.createElement('select');
        (options || []).forEach(function (o) {
          var op = document.createElement('option');
          op.value = o[0]; op.textContent = o[1];
          input.appendChild(op);
        });
      } else {
        input = document.createElement('input');
        input.type = type;
        if (id.indexOf('warp-') === 0) {
          input.name = 'setup-warp';
          input.value = id === 'setup-warp-wg' ? 'wireguard' : id === 'setup-warp-masque' ? 'masque' : 'off';
          row.removeChild(title);
          row.appendChild(input);
          row.appendChild(title);
        }
      }
      input.id = id;
      if (type === 'checkbox') {
        input.checked = SETUP.values[id] === undefined ? true : !!SETUP.values[id];
      } else if (type === 'radio') {
        input.checked = (SETUP.values.warp_transport || 'off') === input.value;
      } else if (SETUP.values[id] !== undefined) {
        input.value = SETUP.values[id];
      } else if (id === 'setup-ui-port') input.value = '8890';
      else if (id === 'setup-xray-port') input.value = '8899';
      else if (id === 'setup-xray-api-port') input.value = '8897';
      else if (id === 'setup-tgws-port') input.value = '443';
      else if (id === 'setup-theme') input.value = 'light';
      row.appendChild(input);
      wrap.appendChild(row);
    });
    var back = $('setup-prev'), next = $('setup-next');
    if (back) back.style.display = step === 0 ? 'none' : '';
    var last = step === 6;
    if (next) next.textContent = last ? _t('btn.save') + ' ✓' : _t('btn.save');
  }
  function setupShow() {
    if (!V.S || V.S.setup_complete !== false) return;
    if (SETUP.shown) return;
    SETUP.shown = true;
    SETUP.step = 0;
    SETUP.values = { 'setup-lan': true, 'setup-scanners': true, 'setup-rate': true,
      'setup-ui-port': V.S.ui_port || 8890, 'setup-xray-port': V.S.xray_port || 8899,
      'setup-xray-api-port': V.S.xray_api_port || 8897, 'setup-tgws-port': V.S.tgws_port || 443,
      'setup-name': V.S.server_name || '', warp_transport: 'off' };
    SETUP.prefill = {
      ui_port: String(V.S.ui_port || 8890), xray_port: String(V.S.xray_port || 8899),
      xray_api_port: String(V.S.xray_api_port || 8897), tgws_port: String(V.S.tgws_port || 443)
    };
    var m = $('setup-modal');
    if (m) { m.removeAttribute('hidden'); m.style.display = ''; }
    setupRender();
  }
  function setupFinish() {
    var d = setupRead();
    var err = setupValidate(true);
    if (err) { setupError(err); return; }
    setupError('');
    var btn = $('setup-next');
    if (btn) btn.disabled = true;
    postJSON('/api/setup/complete', {
      server_name: d.name, password: d.password, pin: d.pin,
      ui_port: setupPort('ui_port', d.ui_port), xray_port: setupPort('xray_port', d.xray_port),
      xray_api_port: setupPort('xray_api_port', d.xray_api_port),
      tgws_port: setupPort('tgws_port', d.tgws_port),
      lan_only: d.lan_only, block_scanners: d.block_scanners, rate_limit: d.rate_limit,
      setup_token: d.setup_token, warp_transport: d.warp_transport
    }).then(function (r) {
      if (!r || r.ok !== true) throw new Error((r && r.error) || _t('t.err-gen'));
      try {
        sessionStorage.setItem('aurora_pin', d.pin);
        sessionStorage.setItem('aurora_token', d.password);
        sessionStorage.setItem(LS.tfa, d.pin);
      } catch (e) { }
      var m = $('setup-modal');
      if (m) { m.setAttribute('hidden', ''); m.style.display = 'none'; }
      toast(r.restart_required ? _t('set.saved') : _t('t.action-ok'), true);
      setTimeout(function () { location.reload(); }, 800);
    }).catch(function (e) {
      setupError((e && e.message) || _t('t.err-gen'));
    }).then(function () {
      if (btn) btn.disabled = false;
    });
  }
  function setupNext() {
    var err = setupValidate();
    if (err) { setupError(err); return; }
    setupError('');
    setupCollect();
    SETUP.step = Math.min(6, SETUP.step + 1);
    setupRender();
  }
  function setupBack() {
    setupError('');
    setupCollect();
    SETUP.step = Math.max(0, SETUP.step - 1);
    setupRender();
  }
  function setupWarpTest() {
    var tr = ((document.querySelector('input[name="setup-warp"]:checked') || {}).value || SETUP.values.warp_transport || 'off');
    if (tr === 'off') { toast(_t('status.off'), true); return; }
    postJSON('/api/setup/warp_test', { transport: tr }).then(function (r) {
      var ok = r && r.ok && r.egress && r.egress !== '-';
      toast(ok ? ('WARP: ' + r.egress + (r.name ? ' · ' + r.name : '')) : ('WARP: ' + ((r && (r.error || r.msg)) || _t('t.err-gen'))), !!ok);
    }).catch(function () { toast(_t('t.err'), false); });
  }

  /* ================= WINDOW ACTIONS ================= */
  window.navTo = navTo;
  window.setLang = setLang;
  window.toast = toast;
  window.setActive = function (tag) {
    tag = tag || activeKeyTag();
    if (!tag) { toast(_t('k.empty'), false); return; }
    postJSON('/api/keys/active', { tag: tag }).then(function (j) {
      toast(j && j.ok ? (_t('status.active') + ': ' + tag) : ((j && j.error) || _t('k.active-err')), !!(j && j.ok));
      loadState(true);
    });
  };
  window.keyAdd = function () {
    var i = ensureInput('keyuri', { tab: 'keys', placeholder: _t('keys.uri-ph'), hidden: false });
    var v = (i.value || '').trim();
    if (!/^vless:\/\//i.test(v)) { toast(_t('k.need-vless'), false); return; }
    postJSON('/api/keys/add', { uri: v }).then(function (j) {
      toast(j && j.ok ? _t('k.add-ok') : ((j && j.error) || _t('k.add-err')), !!(j && j.ok));
      if (j && j.ok) { i.value = ''; loadState(true); }
    });
  };
  window.keyClean = function () {
    postJSON('/api/keys/cleanup', {}).then(function (j) {
      toast(j && j.ok ? _t('k.clean-ok') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
      loadState(true);
    });
  };
  window.cxCopy = function () {
    var v = (($('cx-link') || {}).value || '') || (V.S && V.S.vless_ext && V.S.vless_ext.link) || '';
    copyText(v);
  };
  window.ruCheck = function () {
    postJSON('/api/rusegment/check', {}).then(function (j) {
      V.RU = j || {};
      renderRu(V.S || {});
      toast((j && (j.ok || j.done)) ? _t('ru.done') : _t('ru.run'), true);
      setTimeout(function () {
        getJSON('/api/state').then(function (st) {
          if (st && st.rusegment) { V.RU = st.rusegment; V.S = st; renderRu(st); }
        });
      }, 2500);
    });
  };
  window.ruToggleFail = function () {
    CFG.ruFailOnly = !CFG.ruFailOnly;
    toast(CFG.ruFailOnly ? _t('ru.failonly-on') : _t('ru.failonly'), true);
  };
  window.regionsSave = function () {
    var v = view('rusegment');
    var picked = qa('input[type="checkbox"]:checked', v || document).map(function (b) { return b.value; });
    var ta = q('textarea', v || document);
    var custom = ((ta && ta.value) || '').split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean).join(',');
    postJSON('/api/rusegment/region', {
      regions: picked.length ? picked : ['ru'],
      custom: custom
    }).then(function (j) {
      toast(j && j.ok ? _t('set.saved') : ((j && j.error) || _t('set.save-err')), !!(j && j.ok));
      if (j && j.ok) loadState(true);
    });
  };
  window.tgRestart = tgRestart;
  window.meshJoin = meshJoin;
  window.meshLeave = meshLeave;
  window.meshRegen = meshRegen;
  window.meshRefresh = meshRefresh;
  window.inviteCopy = inviteCopy;
  window.settingsSave = settingsSave;
  window.secLogin = secLogin;
  window.secTwofaEnable = secTwofaEnable;
  window.secTwofaDisable = secTwofaDisable;
  window.secLogout = secLogout;
  window.secRotate = secRotate;
  window.loadLog = loadLog;
  window.checkUpdate = checkUpdate;
  window.startUpdate = startUpdate;
  window.updSave = updSave;
  window.tgCopy = tgCopy;

  function renderAll(soft) {
    var S = V.S || {};
    if (!Object.keys(S).length) return;
    applyFlags(S);
    renderDashboard(S);
    renderKeys(S);
    renderDevices(S);
    renderConnect(S);
    renderRu(S);
    renderCheckProgress(S);
    if (S.warp) warpRender(S.warp);
    if (S.masque) masqueRender(S.masque);
    if (V.UPD) paintUpdate(V.UPD);
    if (!soft && S.check_progress && S.check_progress.state === 'running') loadState(true);
  }

  var ACTS = {
    nav: function (t) { navTo(t.getAttribute('data-tab')); },
    toast: function (t) { toast(t.getAttribute('data-msg') || '', true); },
    lang: function (t, ev) { setLang(((ev && ev.target && ev.target.value) || t.value || 'ru')); },
    'key-activate': function (t) { window.setActive(t.getAttribute('data-tag') || ''); },
    'update-start': function () { window.startUpdate(); },
    'update-save': function () { window.updSave(); },
    'update-check': function () { window.checkUpdate(); },
    'key-add': function () { window.keyAdd(); },
    'key-clean': function () { window.keyClean(); },
    'cx-copy': function () { window.cxCopy(); },
    'regions-save': function () { window.regionsSave(); },
    'ru-check': function () { window.ruCheck(); },
    'ru-toggle-fail': function () { window.ruToggleFail(); },
    'tgws-restart': function () { window.tgRestart(); },
    'tg-toggle': function () { tgToggle(); },
    'mesh-join': function () { window.meshJoin(); },
    'mesh-leave': function () { window.meshLeave(); },
    'mesh-regen': function () { window.meshRegen(); },
    'mesh-refresh': function () { window.meshRefresh(); },
    'settings-save': function () { window.settingsSave(); },
    'invite-copy': function () { window.inviteCopy(); },
    'sec-login': function () { window.secLogin(); },
    'sec-logout': function () { window.secLogout(); },
    'sec-2fa-on': function () { window.secTwofaEnable(); },
    'sec-2fa-off': function () { window.secTwofaDisable(); },
    'sec-rotate': function () { window.secRotate(); },
    'tg-copy': function (t) { window.tgCopy(t.getAttribute('data-copy') || 'link'); },
    'log-load': function () { window.loadLog(); },
    // WARP / MASQUE / сервис
    'warp-probe': function () { warpProbe(); },
    'warp-mode': function (t) { warpMode(t.getAttribute('data-mode') || 'off'); },
    'warp-clear': function () { warpClear(); },
    'warp-use': function () { warpUse(); },
    'warp-select': function (t) { warpSelect(t.getAttribute('data-name2') || ''); },
    'warp-probe-one': function (t) { warpProbeOne(t.getAttribute('data-name2') || ''); },
    'warp-remove-one': function (t) { warpRemoveOne(t.getAttribute('data-name2') || ''); },
    'warp-upload': function () { warpUpload(); },
    'masque-upload': function () { masqueUpload(); },
    'masque-apply': function () { masqueApply(); },
    'masque-clear': function () { masqueClear(); },
    'masque-toggle': function () { masqueToggle(); },
    'masque-create': function () { masqueCreate(); },
    'masque-fetch': function () { masqueFetch(); },
    'masque-select': function (t) { masqueSelect(t.getAttribute('data-name2') || ''); },
    'masque-probe-one': function (t) { masqueProbeOne(t.getAttribute('data-name2') || ''); },
    'masque-remove-one': function (t) { masqueRemoveOne(t.getAttribute('data-name2') || ''); },
    'svc-diag-run': function () { svcDiagRun(); },
    'svc-speed-run': function () { svcSpeedRun(); },
    'svc-auto-save': function () { svcAutoSave(); },
    'svc-auto-run': function () { svcAutoRun(); },
    'svc-backup-pick': function () { svcBackupPick(); },
    'svc-backup-export': function () { svcBackupExport(); },
    'svc-backup-import': function () { svcBackupImport(); },
    'svc-failover-save': function () { svcFailoverSave(); },
    'svc-failover-run': function () { svcFailoverRun(); },
    'svc-notify-save': function () { svcNotifySave(); },
    'svc-notify-test': function () { svcNotifyTest(); },
    'svc-export': function () { svcExport(); },
    'svc-export-copy': function () { svcExportCopy(); },
    'svc-abackup-save': function () { svcAbackupSave(); },
    'svc-abackup-run': function () { svcAbackupRun(); },
    'svc-abackup-download': function () { svcAbackupDownload(); },
    'cx-toggle': function () { vlessToggle(); },
    'tg-toggle': function () { tgToggle(); }
  };
  function actTarget(ev) {
    var node = ev && ev.target;
    return (node && node.closest) ? node.closest('[data-act]') : null;
  }
  function actDispatch(ev) {
    var t = actTarget(ev);
    if (!t) return;
    var fn = ACTS[t.getAttribute('data-act')];
    if (!fn) return;
    if (ev.type === 'click') ev.preventDefault();
    fn(t, ev);
  }
  function bindActions() {
    // capture=true: событие обрабатывается до нативного диалога выбора файла.
    document.addEventListener('click', actDispatch, true);
    document.addEventListener('change', actDispatch, true);
    document.addEventListener('change', function (ev) {
      var t = ev.target;
      if (!t || !t.id) return;
      if (t.id !== 'warp-file' && t.id !== 'masque-file' && t.id !== 'svc-backup-file') return;
      if (t.id === 'warp-file') warpOnFile(ev);
      if (t.id === 'masque-file') masqueOnFile();
      if (t.id === 'svc-backup-file') svcBackupPicked();
    }, true);
    qa('.group-tab').forEach(function (b) {
      b.addEventListener('click', function () {
        var g = b.getAttribute('data-g');
        setGroup(g);
        activateTab(GROUPS[g][0].t);
      });
    });
    qa('.subnav-item').forEach(function (b) {
      b.addEventListener('click', function () { activateTab(b.getAttribute('data-t')); });
    });
    // Сегменты WARP: ставим data-mode на контейнере до actDispatch (capture).
    document.addEventListener('click', function (ev) {
      var b = ev.target && ev.target.closest && ev.target.closest('.seg button');
      if (!b || !b.parentNode) return;
      if (b.parentNode.getAttribute('data-act') === 'warp-mode') {
        b.parentNode.setAttribute('data-mode', b.textContent.trim().toLowerCase());
      }
    }, true);
    qa('.switch, .hero-switch').forEach(function (s) {
      s.addEventListener('click', function () {
        s.classList.toggle('on');
        s.setAttribute('aria-checked', s.classList.contains('on') ? 'true' : 'false');
      });
      s.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); s.click(); }
      });
    });
    var heroSw = q('.hero-switch');
    if (heroSw) heroSw.addEventListener('click', function () {
      var on = !(V.S && V.S.vpn_mode);
      postJSON('/api/vpn_mode', { on: on }).then(function (j) {
        toast(j && j.ok ? (on ? _t('vpn.on') : _t('vpn.off')) : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
        setTimeout(function () { loadState(true); }, on ? 3000 : 1200);
      });
    });
    var lf = q('.page-head input[placeholder]', view('logs') || document);
    if (lf) lf.addEventListener('input', function () {
      V.LOG_FILTER = lf.value || '';
      renderLog(V.LOG_LINES || [], V.LOG_FILTER);
    });
    var rr = view('mesh-routes');
    if (rr) qa('.page-head button', rr).forEach(function (b) {
      if (b.getAttribute('data-act') === 'toast') {
        b.addEventListener('click', function () { routesSave(); });
      }
    });
    var kv = view('keys');
    if (kv) {
      var kb = qa('.page-head button', kv).filter(function (b) { return b.getAttribute('data-act') === 'toast'; });
      if (kb[0]) kb[0].addEventListener('click', function () {
        postJSON('/api/keys/check', {}).then(function (j) {
          toast(j && j.ok ? _t('pool.check') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
        });
      });
    }
    var sv = view('settings');
    if (sv) {
      var sb = qa('.page-head button', sv).filter(function (b) { return b.getAttribute('data-act') === 'toast'; });
      if (sb[0]) sb[0].addEventListener('click', function () {
        if (!window.confirm(_t('set.saved') + '?')) return;
        postJSON('/api/settings/reset', {}).then(function (j) {
          toast(j && j.ok ? _t('t.action-ok') : ((j && j.error) || _t('t.err-gen')), !!(j && j.ok));
          loadState(true);
        });
      });
    }
    var theme = $('theme-btn');
    if (!theme) {
      theme = document.createElement('button');
      theme.id = 'theme-btn';
      theme.className = 'btn sm';
      theme.setAttribute('aria-label', _t('theme.sun'));
      var pills = q('.status-pills');
      if (pills) pills.appendChild(theme); else document.body.appendChild(theme);
    }
    theme.addEventListener('click', toggleTheme);
    $('setup-prev') && $('setup-prev').addEventListener('click', setupBack);
    $('setup-next') && $('setup-next').addEventListener('click', function () {
      if (SETUP.step === 6) setupFinish(); else setupNext();
    });
    $('setup-warp-test') && $('setup-warp-test').addEventListener('click', setupWarpTest);
  }

  /* ================= BOOTSTRAP ================= */
  function bootstrap() {
    var detach = function () {
      initA11y();
      applyLang();
      setGroup('home');
      renderSubnav('home');
      activateTab('dashboard');
    };
    fetch('/api/state', { cache: 'no-store', headers: authHdr() })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok && !j.error) j.error = 'HTTP_' + r.status;
          V.S = j || {};
          applyFlags(V.S);
          detach();
          if (j && j.setup_complete === false) setupShow();
          if (j && j.error) toast(String(j.error), false);
        });
      })
      .catch(function () {
        V.S = {};
        detach();
        toast(_t('t.err'), false);
      });
  }
  document.addEventListener('DOMContentLoaded', function () {
    applyTheme();
    bindActions();
    bootstrap();
  });
})();
