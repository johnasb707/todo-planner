<?php
declare(strict_types=1);
ini_set('display_errors', '0');
header('Cache-Control: no-store');
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");

function respond(int $status, array $result = []): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    exit(json_encode($result, JSON_UNESCAPED_UNICODE));
}

function validTask(mixed $task): bool
{
    if (!is_array($task) || !is_string($task['text'] ?? null) || trim($task['text']) === ''
        || strlen($task['text']) > 960 || !is_bool($task['completed'] ?? null)
        || !is_string($task['time'] ?? null) || !is_string($task['date'] ?? null)) {
        return false;
    }
    if ($task['time'] !== '' && !preg_match('/^([01]\d|2[0-3]):[0-5]\d$/D', $task['time'])) return false;
    if ($task['date'] === '') return true;
    return preg_match('/^(\d{4})-(\d{2})-(\d{2})$/D', $task['date'], $parts)
        && checkdate((int)$parts[2], (int)$parts[3], (int)$parts[1]);
}

function redirectHome(): never
{
    header('Location: ./', true, 303);
    exit;
}

try {
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    if (!$https && !in_array($_SERVER['REMOTE_ADDR'], ['127.0.0.1', '::1'], true)) {
        http_response_code(403);
        exit('Откройте планировщик по HTTPS. Если HTTPS уже включён, проверьте настройки PHP у хостера.');
    }
    session_name('planner_' . substr(hash('sha256', __DIR__), 0, 12));
    session_start(['use_strict_mode' => 1, 'cookie_httponly' => 1, 'cookie_secure' => $https, 'cookie_samesite' => 'Lax']);
    $csrf = $_SESSION['csrf'] ??= bin2hex(random_bytes(24));
    $directory = dirname(__DIR__) . '/planner-private';
    $root = realpath($_SERVER['DOCUMENT_ROOT']);
    if (!$root || !is_dir($directory) || !is_writable($directory)
        || str_starts_with(realpath($directory) . DIRECTORY_SEPARATOR, $root . DIRECTORY_SEPARATOR)) {
        throw new RuntimeException('Invalid private directory');
    }
    umask(0077);
    $db = new PDO('sqlite:' . $directory . '/planner.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $db->exec('PRAGMA busy_timeout=4000');
    $db->exec('CREATE TABLE IF NOT EXISTS planner (id INTEGER PRIMARY KEY CHECK(id=1), password TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0, tasks TEXT NOT NULL)');
    $hash = $db->query('SELECT password FROM planner WHERE id=1')->fetchColumn();
    $setup = !$hash;
    $signedIn = !$setup && hash_equals(hash('sha256', $hash), $_SESSION['account'] ?? '');
    $error = '';
    $method = $_SERVER['REQUEST_METHOD'];
    if (isset($_GET['tasks'])) {
        if (!$signedIn) respond(401);
        if ($method === 'GET') {
            $row = $db->query('SELECT revision, tasks FROM planner WHERE id=1')->fetch(PDO::FETCH_ASSOC);
            respond(200, ['revision' => (int)$row['revision'], 'tasks' => json_decode($row['tasks'], true, 512, JSON_THROW_ON_ERROR)]);
        }
        if ($method !== 'POST' || !hash_equals($csrf, $_SERVER['HTTP_X_PLANNER_TOKEN'] ?? '')) respond(403);
        $raw = file_get_contents('php://input', false, null, 0, 8388609);
        if (strlen($raw) > 8388608) respond(413);
        $data = json_decode($raw, true, 12);
        if (!is_int($data['revision'] ?? null) || !is_array($data['tasks'] ?? null) || !array_is_list($data['tasks'])) respond(400);
        foreach ($data['tasks'] as $task) {
            if (!validTask($task)) respond(400);
        }
        $save = $db->prepare('UPDATE planner SET tasks=?, revision=revision+1 WHERE id=1 AND revision=?');
        $save->execute([json_encode($data['tasks'], JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), $data['revision']]);
        if (!$save->rowCount()) respond(409);
        respond(200, ['revision' => $data['revision'] + 1]);
    }
    if ($method === 'POST') {
        if (!hash_equals($csrf, $_POST['csrf'] ?? '')) redirectHome();
        if (isset($_POST['logout'])) {
            $_SESSION = [];
            session_destroy();
            redirectHome();
        }
        $password = $_POST['password'] ?? '';
        if ($setup) {
            if (!hash_equals(trim(file_get_contents($directory . '/install-key.sha256')), hash('sha256', trim($_POST['key'] ?? '')))) {
                $error = 'Проверьте код установки.';
            } elseif (strlen($password) > 72 || !preg_match('/^.{10,}$/us', $password) || $password !== ($_POST['repeat'] ?? '')) {
                $error = 'Введите одинаковые пароли от 10 символов, до 72 байт.';
            } else {
                $hash = password_hash($password, PASSWORD_DEFAULT);
                $initial = isset($_POST['examples']) ? '[{"text":"Составить список покупок","completed":true,"date":"2026-12-12","time":"09:00"},{"text":"Забрать заказ из пункта выдачи","completed":true,"date":"2026-12-12","time":"11:30"},{"text":"Купить продукты на выходные","completed":false,"date":"2026-12-12","time":"16:00"},{"text":"Разобрать фотографии на телефоне","completed":false,"date":"2026-12-12","time":""},{"text":"Прогуляться в парке","completed":false,"date":"2026-12-13","time":"10:00"},{"text":"Пообедать с родителями","completed":false,"date":"2026-12-13","time":"14:00"},{"text":"Забронировать столик на воскресенье","completed":true,"date":"2026-12-13","time":""},{"text":"Обсудить планы на неделю с коллегами","completed":false,"date":"2026-12-14","time":"09:30"},{"text":"Позвонить в автосервис","completed":false,"date":"2026-12-14","time":"13:00"},{"text":"Сходить на тренировку","completed":false,"date":"2026-12-14","time":"18:30"},{"text":"Подготовить материалы к встрече","completed":true,"date":"2026-12-14","time":""}]' : '[]';
                $create = $db->prepare('INSERT OR IGNORE INTO planner(id, password, tasks) VALUES(1, ?, ?)');
                $create->execute([$hash, $initial]);
                if (!$create->rowCount()) redirectHome();
            }
        } elseif (!password_verify($password, $hash)) {
            $error = 'Проверьте пароль.';
        }
        if (!$error) {
            session_regenerate_id(true);
            $_SESSION = ['account' => hash('sha256', $hash)];
            redirectHome();
        }
        usleep(500000);
    }
} catch (Throwable $exception) {
    error_log('Planner: ' . $exception->getMessage());
    http_response_code(500);
    exit('Проверьте PHP 8.2+, PDO_SQLite и права записи в папку planner-private рядом с корнем сайта.');
}
?>

<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='15' fill='%2318553d'/%3E%3Crect x='10' y='14' width='44' height='40' rx='8' fill='%232d855e'/%3E%3Cpath d='M10 25h44M21 10v8M43 10v8' stroke='%23adf0c4' stroke-width='5' stroke-linecap='round'/%3E%3Cpath d='m21 39 7 7 15-15' stroke='white' stroke-width='6' fill='none' stroke-linejoin='round' stroke-linecap='round'/%3E%3C/svg%3E">
  <link rel="apple-touch-icon" href="apple-touch-icon.png">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Личный список задач с отметками о выполнении и сохранением на сервере.">
  <script>
    function preference(name) {
      try { return localStorage.getItem('planner.' + name); } catch { return null; }
    }
    function remember(name, value) {
      try { localStorage.setItem('planner.' + name, value); } catch {}
    }
    document.documentElement.dataset.theme = preference('theme') ||
      (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  </script>
  <title>Список задач</title>
  <style>
    /* Hallmark · theme: Dose · genre: modern-minimal · shape: app screen · signature: checklist and live completion */
    /* Hallmark · pre-emit critique: P4 H5 E4 S4 R5 V4 · weakest: S, completion is tied directly to this list */
    :root {
      --paper: #f6f7f1;
      --surface: #fff;
      --ink: #17241d;
      --muted: #55655b;
      --line: #e2e8de;
      --field-line: #bfcbbf;
      --input-line: #829083;
      --accent: #20583d;
      --accent-hover: #174630;
      --accent-soft: #e5efe4;
      --progress-bg: #edf3e9;
      --progress-track: #d7e4d8;
      --danger: #a3312c;
      --danger-soft: #fff1ef;
      --shadow: 0 16px 42px -26px #23382840, 0 2px 6px #23382809;
      --font-body: "Segoe UI", system-ui, sans-serif;
      --radius: 12px;
      --frame: 1096px;
      --ice: #0867dc;
      --flake: #98aaf7;
      --tip: #363b40;
      --tip-text: #fff;
    }
    :root[data-theme="dark"] {
      color-scheme: dark;
      --paper: #101714;
      --surface: #19241f;
      --ink: #edf5ef;
      --muted: #b0c2b9;
      --line: #33463b;
      --field-line: #50665a;
      --input-line: #748e80;
      --accent: #87deb3;
      --accent-hover: #a4efca;
      --accent-soft: #274c3a;
      --progress-bg: #1c3027;
      --progress-track: #3a5447;
      --danger: #ffaba6;
      --danger-soft: #502b29;
      --ice: #88c6ff;
      --flake: #e2efff;
      --shadow: none;
    }
    .tools { display: flex; align-items: center; gap: 4px; }
    .tools .date { margin-inline-end: 8px; }
    .tool {
      position: relative; display: grid; place-items: center; width: 40px; height: 40px;
      color: var(--ink); background: transparent; border: 0; border-radius: 10px;
    }
    .tool:hover { background: var(--progress-bg); }
    #snow-toggle[aria-pressed="true"], #snow-toggle:hover { color: var(--ice); }
    .tool::after {
      content: attr(aria-label); position: absolute; top: calc(100% + 8px); right: 0;
      background: var(--tip); color: var(--tip-text); padding: 8px 12px; font-size: 13px;
      white-space: nowrap; border-radius: 8px; pointer-events: none; z-index: 4;
    }
    .tool::before {
      content: ""; position: absolute; top: calc(100% + 4px); width: 10px; height: 10px;
      transform: rotate(45deg); background: var(--tip); z-index: 4; pointer-events: none;
    }
    .tool:not(:hover,:focus-visible)::after, .tool:not(:hover,:focus-visible)::before { display: none; }
    body { isolation: isolate; }
    #snow { position: fixed; inset: 0; width: 100%; height: 100%; pointer-events: none; z-index: -1; }
    [data-theme="dark"] .moon, [data-theme="light"] .sun { display: none; }
    @media (max-width: 490px) { .tools .date { display: none; } }

    *, *::before, *::after { box-sizing: border-box; }
    html, body { overflow-x: clip; }
    body {
      margin: 0;
      min-height: 100vh;
      background: var(--paper);
      color: var(--ink);
      font: 16px/1.5 var(--font-body);
    }
    h1, h2, p { margin: 0; }
    h1, h2 { min-width: 0; overflow-wrap: break-word; text-wrap: balance; }
    button, input { font: inherit; }
    button { cursor: pointer; }
    :is(button, input):disabled { cursor: not-allowed; opacity: .6; }
    [hidden] { display: none !important; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
    .frame { width: min(var(--frame), calc(100% - 48px)); margin-inline: auto; }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: clip;
      clip-path: inset(50%);
      white-space: nowrap;
    }
    .icon {
      width: 20px;
      height: 20px;
      fill: none;
      stroke: currentColor;
      stroke-width: 1.65;
      stroke-linecap: round;
      stroke-linejoin: round;
      flex: none;
    }

    .topbar { background: var(--surface); border-bottom: 1px solid var(--line); }
    .topbar-inner { height: 68px; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .brand { display: flex; align-items: center; gap: 12px; font-size: 15px; font-weight: 700; }
    .brand-mark {
      display: grid;
      width: 34px;
      height: 34px;
      place-items: center;
      border-radius: 9px;
      background: var(--accent);
      color: var(--surface);
    }
    .date { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 14px; }
    .date .icon { width: 17px; height: 17px; }
    main { padding-block: 64px 36px; }
    .overview {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 248px;
      align-items: center;
      gap: 28px;
      margin-bottom: 32px;
    }
    h1 { font-size: 55px; line-height: 1.05; letter-spacing: -.055em; font-weight: 750; }
    .intro p { color: var(--muted); margin-top: 12px; }
    .progress-card {
      display: grid;
      gap: 8px;
      padding: 16px;
      background: var(--progress-bg);
      border: 1px solid var(--progress-track);
      border-radius: var(--radius);
    }
    .progress-heading { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
    .progress-heading h2 { font-size: 14px; font-weight: 650; }
    .percentage { color: var(--accent); font-size: 24px; line-height: 1; font-weight: 750; font-variant-numeric: tabular-nums; }
    progress {
      appearance: none;
      border: 0;
      border-radius: 99px;
      width: 100%;
      height: 7px;
      background: var(--progress-track);
      color: var(--accent);
    }
    progress::-webkit-progress-bar { background: var(--progress-track); border-radius: 99px; }
    progress::-webkit-progress-value { background: var(--accent); border-radius: 99px; }
    progress::-moz-progress-bar { background: var(--accent); border-radius: 99px; }
    .progress-caption { color: var(--muted); font-size: 13px; }

    .board { border: 1px solid var(--line); border-radius: 20px; background: var(--surface); box-shadow: var(--shadow); }
    .composer { padding: 24px 24px 20px; }
    .composer label { display: block; margin-bottom: 8px; font-size: 14px; font-weight: 650; }
    .form-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; }
    .task-input {
      min-width: 0;
      width: 100%;
      height: 46px;
      padding: 0 12px;
      border: 1px solid var(--input-line);
      border-radius: var(--radius);
      background: var(--surface);
      color: var(--ink);
    }
    .task-input::placeholder { color: var(--muted); }
    .task-input:hover { border-color: var(--muted); }
    .task-input[aria-invalid="true"] { border-color: var(--danger); }
    .add-button {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding-inline: 16px;
      min-height: 46px;
      border: 1px solid var(--accent);
      border-radius: var(--radius);
      background: var(--accent);
      color: var(--surface);
      font-size: 14px;
      font-weight: 650;
    }
    .add-button:hover { background: var(--accent-hover); }
    .add-button:active { transform: translateY(1px); }
    .form-error { margin-top: 8px; color: var(--danger); font-size: 14px; }
    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 8px 24px;
      border-block: 1px solid var(--line);
    }
    .filters { display: flex; flex-wrap: wrap; gap: 4px; }
    .filter {
      min-height: 44px;
      padding-inline: 12px;
      border: 0;
      border-radius: 9px;
      background: var(--surface);
      color: var(--muted);
      font-size: 14px;
      font-weight: 600;
    }
    .filter:hover { background: var(--progress-bg); color: var(--ink); }
    .filter[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent-hover); }
    .filter:active { transform: translateY(1px); }
    .task-count { white-space: nowrap; color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; }

    .empty {
      min-height: 278px;
      padding: 36px 20px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
    }
    .empty-graphic {
      position: relative;
      display: grid;
      place-items: center;
      width: 92px;
      height: 80px;
      isolation: isolate;
      margin-bottom: 16px;
      color: var(--accent);
    }
    .empty-graphic::before {
      content: "";
      position: absolute;
      inset: 3px 8px;
      z-index: -2;
      border-radius: 50%;
      background: var(--progress-bg);
    }
    .empty-graphic::after {
      content: "";
      position: absolute;
      z-index: -1;
      width: 43px;
      height: 55px;
      border-radius: 8px;
      border: 1px solid var(--progress-track);
      background: var(--accent-soft);
      transform: translate(6px, 1px) rotate(13deg);
    }
    .empty-sheet {
      display: grid;
      place-items: center;
      width: 43px;
      height: 55px;
      border: 1px solid var(--field-line);
      border-radius: 8px;
      background: var(--surface);
      transform: translate(-4px, -2px) rotate(-8deg);
    }
    .empty-sheet .icon { width: 27px; height: 27px; }
    .empty h2 { font-size: 20px; letter-spacing: -.02em; }
    .empty p { margin-top: 4px; max-width: 45ch; color: var(--muted); font-size: 14px; }
    .tasks { list-style: none; padding: 4px 24px; margin: 0; }
    .task {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      gap: 12px;
      min-height: 64px;
    }
    .task + .task { border-top: 1px solid var(--line); }
    .task label {
      display: flex;
      align-items: center;
      gap: 12px;
      min-height: 44px;
      padding-block: 8px;
      cursor: pointer;
    }
    .task input[type="checkbox"] {
      appearance: none;
      flex: 0 0 22px;
      width: 22px;
      height: 22px;
      margin: 0;
      display: grid;
      place-content: center;
      border: 1px solid var(--muted);
      border-radius: 6px;
      background: var(--surface);
      cursor: pointer;
    }
    .task label:hover input { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
    .task input:checked { background: var(--accent); border-color: var(--accent); color: var(--surface); }
    .task input:checked::after {
      content: "";
      width: 10px;
      height: 6px;
      border-bottom: 2px solid currentColor;
      border-left: 2px solid currentColor;
      transform: translateY(-1px) rotate(-45deg);
    }
    .task-name { overflow-wrap: anywhere; }
    .task input:checked + .task-name { color: var(--muted); text-decoration: line-through; }
    .delete {
      display: grid;
      place-items: center;
      width: 44px;
      height: 44px;
      padding: 0;
      border: 0;
      border-radius: 9px;
      background: var(--surface);
      color: var(--muted);
    }
    .delete:hover { background: var(--danger-soft); color: var(--danger); }
    .delete:active { transform: translateY(1px); }
    .undo {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      border-top: 1px solid var(--line);
      padding: 4px 24px;
      color: var(--muted);
      font-size: 14px;
    }
    .undo button {
      min-height: 44px;
      padding-inline: 8px;
      border: 0;
      border-radius: 8px;
      background: var(--surface);
      color: var(--accent);
      font-weight: 650;
    }
    .undo button:hover { background: var(--accent-soft); }
    .storage-note { display: flex; align-items: center; gap: 8px; margin-top: 16px; color: var(--muted); font-size: 13px; }
    .storage-note .icon { width: 15px; height: 15px; }
    .storage-note.is-warning { color: var(--danger); }
    .storage-note { flex-wrap: wrap; }
    .storage-note a { color: var(--accent); }
    noscript p { padding: 16px 24px; color: var(--danger); }

    .planner { display: grid; grid-template-columns: 308px minmax(0, 1fr); align-items: start; gap: 24px; }
    .calendar { padding: 16px; }
    .month-bar, .day-actions { display: flex; align-items: center; justify-content: space-between; gap: 4px; }
    .month-bar h2 { font-size: 17px; }
    .month-bar h2::first-letter, #selected-date::first-letter { text-transform: uppercase; }
    .month-bar button, .day-actions button, .days button, .reschedule {
      border: 0;
      background: var(--surface);
      color: var(--ink);
      border-radius: 9px;
      min-height: 40px;
      font-size: 14px;
      padding: 0 8px;
    }
    .month-bar button { width: 40px; font-size: 24px; }
    .week, .days { display: grid; grid-template-columns: repeat(7, minmax(0, 1fr)); text-align: center; }
    .week { font-size: 13px; color: var(--muted); margin: 12px 0 4px; }
    .days button { position: relative; padding: 0; font-variant-numeric: tabular-nums; }
    .days [aria-current] { box-shadow: inset 0 0 0 1px var(--accent); }
    .days .scheduled::after {
      content: "";
      position: absolute;
      bottom: 4px;
      left: calc(50% - 2px);
      width: 4px;
      height: 4px;
      border-radius: 50%;
      background: currentColor;
    }
    .day-actions { border-top: 1px solid var(--line); margin-top: 12px; padding-top: 12px; }
    .day-actions button { padding: 0 12px; color: var(--accent); font-weight: 600; }
    .calendar button:hover, .reschedule:hover { background: var(--progress-bg); }
    .calendar [aria-pressed="true"] { background: var(--accent); color: var(--surface); }
    .reschedule { display: grid; place-items: center; color: var(--muted); width: 40px; }
    .task { grid-template-columns: minmax(0, 1fr) auto auto; gap: 4px; }
    .schedule-editor { grid-column: 1 / -1; display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding-bottom: 12px; }
    .schedule-editor input { border: 1px solid var(--input-line); padding: 8px; border-radius: 8px; color: var(--ink); background: var(--surface); }
    .schedule-editor button { color: var(--accent); }
    .time-field { display: flex; align-items: center; gap: 8px; margin-top: 12px; }
    .time-field label { margin: 0; color: var(--muted); font-weight: 400; }
    input[type="time"] { padding: 4px 8px; border: 1px solid var(--input-line); border-radius: 8px; color: var(--ink); background: var(--surface); min-height: 36px; }
    .task-time { color: var(--accent); font-size: 14px; font-weight: 650; font-variant-numeric: tabular-nums; }
    .task input:checked ~ .task-name { color: var(--muted); text-decoration: line-through; }
    .task label { flex-wrap: wrap; }
    .task-name { flex: 1; min-width: 5ch; }
    .toolbar { flex-wrap: wrap; }
    @media (max-width: 880px) {
      .planner { grid-template-columns: minmax(0, 1fr); gap: 16px; }
      .calendar { padding: 12px 16px; }
      .day-actions { margin-top: 4px; padding-top: 4px; }
      .week { margin-top: 4px; }
      .days button { min-height: 36px; }
      main { padding-top: 24px; }
      .overview { margin-bottom: 16px; }
    }
    @media (max-width: 620px) {
      .frame { width: calc(100% - 32px); }
      .topbar-inner { height: 60px; }
      main { padding-top: 20px; }
      .overview { grid-template-columns: minmax(0, 1fr); gap: 12px; margin-bottom: 12px; }
      .progress-card { padding: 12px 16px; gap: 4px; }
      .percentage { font-size: 20px; }
      h1 { font-size: 34px; }
      .intro p { margin-top: 8px; }
      .composer { padding: 16px; }
      .toolbar, .undo { padding-inline: 16px; }
      .filter { padding-inline: 8px; }
      .tasks { padding-inline: 16px; }
      .empty { min-height: 240px; padding-block: 24px; }
    }
    @media (max-width: 380px) {
      .form-row { grid-template-columns: minmax(0, 1fr); }
      .toolbar { flex-wrap: wrap; gap: 4px 12px; }
    }
  
    .login { width: min(420px, calc(100% - 32px)); margin: 8vh auto; padding: 28px; }
    .login h1 { font-size: 30px; letter-spacing: -.03em; }
    .login form, .login label { display: grid; gap: 8px; }
    .login form { margin-top: 24px; gap: 16px; }
    .login label { font-size: 15px; }
    .login .examples { display: flex; align-items: center; }
    .login input[type=checkbox] { width: 18px; height: 18px; accent-color: var(--accent); }
    </style>
</head>
<body>
  <svg width="0" height="0" aria-hidden="true" style="position:absolute">
    <symbol id="icon-list" viewBox="0 0 24 24"><path d="m3.5 6.5 1.5 1.5 2.5-3M11 7h9m-16.5 5.5L5 14l2.5-3M11 13h9m-16.5 5.5L5 20l2.5-3M11 19h9"/></symbol>
    <symbol id="icon-calendar" viewBox="0 0 24 24"><rect x="4" y="6" width="16" height="14" rx="2"/><path d="M8 4v4m8-4v4M4 10h16"/></symbol>
    <symbol id="icon-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
    <symbol id="icon-delete" viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3m3 0-1 13H7L6 7m4 4v5m4-5v5"/></symbol>
    <symbol id="icon-device" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></symbol>
  </svg>

  <header class="topbar">
    <div class="frame topbar-inner">
      <div class="brand">
        <span class="brand-mark"><svg class="icon" aria-hidden="true"><use href="#icon-list"/></svg></span>
        Мои дела
      </div>
      <div class="tools">
      <div class="date" id="date-display" hidden>
        <svg class="icon" aria-hidden="true"><use href="#icon-calendar"/></svg>
        <time id="today"></time>
      </div>
      <button class="tool" id="snow-toggle" type="button" aria-label="Включить снег" aria-pressed="false">
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
          <path id="ray" d="M12 12V1.5M9 3l3 3 3-3"/>
          <use href="#ray" transform="rotate(60 12 12)"/><use href="#ray" transform="rotate(120 12 12)"/>
          <use href="#ray" transform="rotate(180 12 12)"/><use href="#ray" transform="rotate(240 12 12)"/>
          <use href="#ray" transform="rotate(300 12 12)"/>
        </svg>
      </button>
      <button class="tool" id="theme-toggle" type="button" aria-label="Тёмная тема">
        <svg class="icon moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14Z"/></svg>
        <svg class="icon sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></svg>
      </button>
      <?php if ($signedIn): ?>
      <form method="post">
        <input type="hidden" name="csrf" value="<?= $csrf ?>">
        <button type="submit" class="tool" aria-label="Выйти" name="logout">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M10 4H4v16h6M9 12h12m-5-5 5 5-5 5"/></svg>
        </button>
      </form>
      <?php endif; ?>
      </div>
    </div>
  </header>

  <canvas id="snow" aria-hidden="true" hidden></canvas>
  <script>
    const root = document.documentElement;
    const themeButton = document.querySelector('#theme-toggle');
    const snowButton = document.querySelector('#snow-toggle');
    const canvas = document.querySelector('#snow');
    const context = canvas.getContext('2d');
    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
    let flakes = [];
    let animation;
    let lastFrame;
    let snowEnabled = preference('snow') === 'on';

    function paintSnow(now) {
      const elapsed = Math.min((now - lastFrame) / 1000, 0.05);
      lastFrame = now;
      context.clearRect(0, 0, innerWidth, innerHeight);
      for (const flake of flakes) {
        flake.y += elapsed * (18 + flake.radius * 8);
        if (flake.y > innerHeight + 5) flake.y = -5;
        const x = flake.x + 14 * Math.sin(now / 2100 + flake.phase);
        context.globalAlpha = flake.opacity;
        context.beginPath();
        context.arc(x, flake.y, flake.radius, 0, Math.PI * 2);
        context.fill();
      }
      if (!reducedMotion.matches) animation = requestAnimationFrame(paintSnow);
    }

    function refreshSnow() {
      cancelAnimationFrame(animation);
      snowButton.setAttribute('aria-pressed', String(snowEnabled));
      snowButton.setAttribute('aria-label', snowEnabled ? 'Выключить снег' : 'Включить снег');
      canvas.hidden = !snowEnabled;
      if (!snowEnabled || document.hidden) return;
      const scale = Math.min(2, devicePixelRatio);
      canvas.width = innerWidth * scale;
      canvas.height = innerHeight * scale;
      context.scale(scale, scale);
      context.fillStyle = getComputedStyle(root).getPropertyValue('--flake').trim();
      flakes = Array.from({length: Math.min(180, Math.ceil(innerWidth * innerHeight / 10000))}, () => ({
        x: Math.random() * innerWidth, y: Math.random() * innerHeight,
        radius: 1 + Math.random() * 3.5, phase: Math.random() * Math.PI * 2,
        opacity: 0.16 + Math.random() * 0.24
      }));
      lastFrame = performance.now();
      paintSnow(lastFrame);
    }

    function updateAppearance() {
      themeButton.setAttribute('aria-label', root.dataset.theme === 'dark' ? 'Светлая тема' : 'Тёмная тема');
      refreshSnow();
    }
    themeButton.onclick = () => {
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      remember('theme', root.dataset.theme);
      updateAppearance();
    };
    snowButton.onclick = () => {
      snowEnabled = !snowEnabled;
      remember('snow', snowEnabled ? 'on' : 'off');
      refreshSnow();
    };
    window.addEventListener('resize', refreshSnow);
    document.addEventListener('visibilitychange', refreshSnow);
    reducedMotion.addEventListener('change', refreshSnow);
    updateAppearance();
  </script>
  <?php if (!$signedIn): ?>
  <main class="login board">
    <h1><?= $setup ? 'Настройка планировщика' : 'Вход в планировщик' ?></h1>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= $csrf ?>">
      <?php if ($setup): ?>
      <label>Код установки<input class="task-input" name="key" autocomplete="off" required></label>
      <label>Новый пароль (от 10 символов)<input class="task-input" type="password" name="password" minlength="10" autocomplete="new-password" required></label>
      <label>Повторите пароль<input class="task-input" type="password" name="repeat" autocomplete="new-password" required></label>
      <label class="examples"><input type="checkbox" name="examples">Добавить примеры на 12–14 декабря 2026 г.</label>
      <?php else: ?>
      <label>Пароль<input class="task-input" name="password" type="password" autocomplete="current-password" required></label>
      <?php endif; ?>
      <?php if ($error): ?><p role="alert" class="form-error"><?= htmlspecialchars($error) ?></p><?php endif; ?>
      <button class="add-button" type="submit"><?= $setup ? 'Создать планировщик' : 'Войти' ?></button>
    </form>
  </main>
  <?php else: ?>
  <main class="frame">
    <section class="overview" aria-labelledby="page-title">
      <div class="intro">
        <h1 id="page-title">Список задач</h1>
        <p id="selected-date" aria-live="polite"></p>
      </div>
      <div class="progress-card">
        <div class="progress-heading">
          <h2 id="progress-label">Выполнение</h2>
          <output class="percentage" id="percentage" aria-hidden="true">0%</output>
        </div>
        <progress id="progress" value="0" max="1" aria-labelledby="progress-label"></progress>
        <p class="progress-caption" id="progress-caption">Выполнено 0 из 0</p>
      </div>
    </section>

    <div class="planner">
    <aside class="board calendar" aria-label="Календарь" hidden>
      <div class="month-bar">
        <button type="button" id="previous" aria-label="Предыдущий месяц">‹</button>
        <h2 id="month" aria-live="polite"></h2>
        <button type="button" id="next" aria-label="Следующий месяц">›</button>
      </div>
      <div class="week" aria-hidden="true"><span>Пн</span><span>Вт</span><span>Ср</span><span>Чт</span><span>Пт</span><span>Сб</span><span>Вс</span></div>
      <div class="days" id="days"></div>
      <div class="day-actions">
        <button id="go-today" type="button">Сегодня</button>
        <button id="undated" type="button">Без даты</button>
      </div>
    </aside>
    <section class="board" aria-label="Управление задачами">
      <form class="composer" id="task-form" hidden>
        <label id="new-task-label" for="task-input">Новая задача</label>
        <div class="form-row">
          <input class="task-input" id="task-input" type="text" maxlength="240" autocomplete="off" placeholder="Что нужно сделать?">
          <button class="add-button" type="submit"><svg class="icon" aria-hidden="true"><use href="#icon-plus"/></svg>Добавить</button>
        </div>
        <div class="time-field">
          <label for="task-time">Время (по желанию)</label>
          <input type="time" id="task-time">
        </div>
        <p class="form-error" id="form-error" hidden>Введите название задачи.</p>
      </form>

      <div class="toolbar" id="toolbar" hidden>
        <div class="filters" role="group" aria-label="Показать задачи">
          <button class="filter" type="button" data-filter="all" aria-pressed="true">Все</button>
          <button class="filter" type="button" data-filter="active" aria-pressed="false">Активные</button>
          <button class="filter" type="button" data-filter="completed" aria-pressed="false">Выполненные</button>
        </div>
        <span class="task-count" id="task-count">0 задач</span>
      </div>

      <ul class="tasks" id="tasks" aria-label="Задачи" hidden></ul>
      <div class="empty" id="empty" hidden>
        <div class="empty-graphic" aria-hidden="true">
          <div class="empty-sheet"><svg class="icon"><use href="#icon-list"/></svg></div>
        </div>
        <h2 id="empty-title">Пока нет задач</h2>
        <p id="empty-description">Добавьте первую задачу в поле выше.</p>
      </div>

      <div class="undo" id="undo" hidden>
        <span>Задача удалена</span>
        <button id="undo-button" type="button">Вернуть</button>
      </div>
      <noscript><p>Чтобы добавлять задачи, включите JavaScript в браузере.</p></noscript>
    </section>
    </div>

    <p class="storage-note" id="storage-note" hidden>
      <svg class="icon" aria-hidden="true"><use href="#icon-device"/></svg>
      <span id="storage-text">Загрузка задач…</span>
    </p>
    <div class="sr-only" id="status" role="status"></div>
  </main>

  <template id="task-template">
    <li class="task">
      <label><input type="checkbox"><time class="task-time" hidden></time><span class="task-name"></span></label>
      <button class="reschedule" type="button" title="Изменить дату и время" aria-expanded="false"><svg class="icon" aria-hidden="true"><use href="#icon-calendar"/></svg></button>
      <button class="delete" type="button"><svg class="icon" aria-hidden="true"><use href="#icon-delete"/></svg></button>
      <form class="schedule-editor" hidden>
        <input type="date" min="0001-01-01" max="9999-12-31" aria-label="Дата задачи">
        <input type="time" aria-label="Время задачи">
        <button class="filter" type="submit">Сохранить</button>
        <button class="filter clear-date" type="button">Без даты</button>
        <button class="filter cancel" type="button">Отмена</button>
      </form>
    </li>
  </template>

  <script>
    const form = document.querySelector('#task-form');
    const input = document.querySelector('#task-input');
    const formError = document.querySelector('#form-error');
    const toolbar = document.querySelector('#toolbar');
    const filters = [...document.querySelectorAll('.filter')];
    const list = document.querySelector('#tasks');
    const template = document.querySelector('#task-template');
    const empty = document.querySelector('#empty');
    const emptyTitle = document.querySelector('#empty-title');
    const emptyDescription = document.querySelector('#empty-description');
    const progress = document.querySelector('#progress');
    const percentage = document.querySelector('#percentage');
    const progressCaption = document.querySelector('#progress-caption');
    const taskCount = document.querySelector('#task-count');
    const undo = document.querySelector('#undo');
    const undoButton = document.querySelector('#undo-button');
    const storageNote = document.querySelector('#storage-note');
    const storageText = document.querySelector('#storage-text');
    const status = document.querySelector('#status');
    const pluralRules = new Intl.PluralRules('ru');
    const taskWords = { one: 'задача', few: 'задачи', many: 'задач', other: 'задачи' };

    const timeInput = document.querySelector('#task-time');
    const days = document.querySelector('#days');
    const undated = document.querySelector('#undated');
    const shortDate = new Intl.DateTimeFormat('ru', {day: 'numeric', month: 'long'});
    const longDate = new Intl.DateTimeFormat('ru', {weekday: 'long', day: 'numeric', month: 'long', year: 'numeric'});
    const monthFormat = new Intl.DateTimeFormat('ru', {month: 'long', year: 'numeric'});
    let todayKey = dateKey(new Date());
    let selected = dayFromUrl();
    let month = monthStart(selected || todayKey);
    let activeFilter = filterFromUrl();
    let recentlyDeleted = null;
    const planner = document.querySelector('.planner');
    let tasks = [];
    let revision = 0;
    let committed = [];
    let committedUndo = null;

    function dateKey(date) {
      return [String(date.getFullYear()).padStart(4, '0'), String(date.getMonth() + 1).padStart(2, '0'),
        String(date.getDate()).padStart(2, '0')].join('-');
    }

    function monthStart(key) {
      return new Date(key.slice(0, 7) + '-01T12:00');
    }

    function dayFromUrl() {
      const day = location.hash.slice(1).split('/')[0];
      if (day === 'undated') return '';
      if (/^\d{4}-\d{2}-\d{2}$/.test(day) && dateKey(new Date(day + 'T12:00')) === day) return day;
      return todayKey;
    }

    function filterFromUrl() {
      const filter = location.hash.slice(1).split('/').pop();
      return filters.some(button => button.dataset.filter === filter) ? filter : 'all';
    }

    function showStorageError(message) {
      storageNote.classList.add('is-warning');
      storageText.textContent = message;
      status.textContent = storageText.textContent;
    }

    function savedState() {
      committed = structuredClone(tasks);
      committedUndo = structuredClone(recentlyDeleted);
      storageNote.classList.remove('is-warning');
      storageText.textContent = 'Задачи сохранены на сервере';
    }

    async function initialize() {
      storageNote.hidden = false;
      storageText.textContent = 'Загрузка задач…';
      planner.inert = true;
      try {
        const response = await fetch('?tasks');
        if (response.status === 401) return location.reload();
        if (!response.ok) throw new Error();
        const data = await response.json();
        revision = data.revision;
        tasks = data.tasks;
        if (!Array.isArray(tasks) || !tasks.every(task => task && typeof task.text === 'string' && typeof task.completed === 'boolean')) throw new Error();
        savedState();
        render();
        planner.inert = false;
      } catch {
        showStorageError('Не удалось получить задачи с сервера. Обновите страницу.');
      }
    }

    async function saveTasks() {
      planner.inert = true;
      try {
        const response = await fetch('?tasks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Planner-Token': '<?= $csrf ?>' },
          body: JSON.stringify({ tasks, revision })
        });
        if (response.status === 401) return location.reload();
        if (!response.ok) throw new Error(String(response.status));
        revision = (await response.json()).revision;
        savedState();
        return true;
      } catch (error) {
        tasks = structuredClone(committed);
        recentlyDeleted = structuredClone(committedUndo);
        render();
        showStorageError(error.message === '409' ? 'Список изменился в другой вкладке. Обновите страницу и повторите действие.' : 'Не удалось подтвердить сохранение. Проверьте хранилище и обновите страницу.');
        return false;
      } finally {
        planner.inert = false;
      }
    }

    function showFilter(filter) {
      activeFilter = filter;
      const url = new URL(location.href);
      const day = selected === todayKey ? '' : selected || 'undated';
      url.hash = [day, filter === 'all' ? '' : filter].filter(Boolean).join('/');
      history.replaceState(null, '', url);
    }

    function selectDay(key) {
      selected = key;
      if (key) month = monthStart(key);
      showFilter('all');
      render();
    }

    function drawCalendar() {
      document.querySelector('#month').textContent = monthFormat.format(month);
      const counts = new Map();
      for (const task of tasks) {
        const key = task.date || '';
        counts.set(key, (counts.get(key) || 0) + 1);
      }
      undated.textContent = 'Без даты (' + (counts.get('') || 0) + ')';
      undated.setAttribute('aria-pressed', String(!selected));
      const buttons = [];
      const date = new Date(month);
      while (date.getMonth() === month.getMonth()) {
        const key = dateKey(date);
        const button = document.createElement('button');
        button.textContent = date.getDate();
        button.dataset.day = key;
        if (date.getDate() === 1) button.style.gridColumnStart = date.getDay() || 7;
        if (key === todayKey) button.setAttribute('aria-current', 'date');
        button.setAttribute('aria-pressed', String(key === selected));
        const count = counts.get(key) || 0;
        button.classList.toggle('scheduled', count > 0);
        button.title = longDate.format(date) + ' — ' + count + ' ' + taskWords[pluralRules.select(count)];
        button.setAttribute('aria-label', button.title);
        button.addEventListener('click', () => {
          selectDay(key);
          days.querySelector('[aria-pressed="true"]').focus({preventScroll: true});
        });
        buttons.push(button);
        date.setDate(date.getDate() + 1);
      }
      days.replaceChildren(...buttons);
    }

    function changeMonth(offset) {
      const next = new Date(month);
      next.setMonth(next.getMonth() + offset);
      if (next.getFullYear() < 1 || next.getFullYear() > 9999) return;
      month = next;
      drawCalendar();
    }

    document.querySelector('#previous').onclick = () => changeMonth(-1);
    document.querySelector('#next').onclick = () => changeMonth(1);
    document.querySelector('#go-today').onclick = () => selectDay(todayKey);
    undated.onclick = () => selectDay('');

    function matchesFilter(task) {
      if (activeFilter === 'all') return true;
      return task.completed === (activeFilter === 'completed');
    }

    function render(focusTask, focusIndex, focusSelector) {
      drawCalendar();
      const day = selected && new Date(selected + 'T12:00');
      const dayLabel = selected === todayKey ? 'сегодня' : day ? shortDate.format(day) : '';
      document.querySelector('#selected-date').textContent = day ? longDate.format(day) : 'Задачи без даты';
      document.querySelector('#new-task-label').textContent = day ? 'Новая задача на ' + dayLabel : 'Новая задача без даты';
      document.querySelector('#progress-label').textContent = day ? 'За ' + dayLabel : 'Без даты';
      const scheduled = tasks.filter(task => (task.date || '') === selected);
      scheduled.sort((a, b) => (a.time || '99:99').localeCompare(b.time || '99:99'));
      const completed = scheduled.filter(task => task.completed).length;
      const percent = scheduled.length ? Math.round(completed / scheduled.length * 100) : 0;
      progress.value = percent / 100;
      percentage.textContent = percent + '%';
      progressCaption.textContent = 'Выполнено ' + completed + ' из ' + scheduled.length;

      filters.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.filter === activeFilter)));
      const visibleTasks = scheduled.filter(matchesFilter);
      taskCount.textContent = visibleTasks.length + ' ' + taskWords[pluralRules.select(visibleTasks.length)];
      const rows = visibleTasks.map(renderTask);
      list.replaceChildren(...rows);
      list.hidden = rows.length === 0;
      empty.hidden = rows.length > 0;
      undo.hidden = recentlyDeleted === null;

      if (scheduled.length === 0) {
        emptyTitle.textContent = 'Пока нет задач';
        emptyDescription.textContent = 'Добавьте первую задачу в поле выше.';
      } else if (activeFilter === 'completed') {
        emptyTitle.textContent = 'Нет выполненных задач';
        emptyDescription.textContent = 'Отмеченные задачи появятся здесь.';
      } else {
        emptyTitle.textContent = 'Нет активных задач';
        emptyDescription.textContent = 'Все задачи из списка выполнены.';
      }

      if (focusSelector) {
        const index = visibleTasks.indexOf(focusTask);
        const row = rows[index === -1 ? Math.min(focusIndex, rows.length - 1) : index];
        const fallback = focusSelector === '.delete' && recentlyDeleted ? undoButton : input;
        (row?.querySelector(focusSelector) ?? fallback).focus();
      }
    }

    function renderTask(task, index) {
      const row = template.content.firstElementChild.cloneNode(true);
      const checkbox = row.querySelector('input');
      const removeButton = row.querySelector('.delete');
      const clock = row.querySelector('.task-time');
      if (task.time) {
        clock.textContent = task.time;
        clock.hidden = false;
      }
      const edit = row.querySelector('.reschedule');
      const editor = row.querySelector('.schedule-editor');
      const dateField = editor.querySelector('[type=date]');
      const timeField = editor.querySelector('[type=time]');
      edit.setAttribute('aria-label', 'Изменить дату и время задачи «' + task.text + '»');
      edit.onclick = () => {
        editor.hidden = !editor.hidden;
        edit.setAttribute('aria-expanded', String(!editor.hidden));
        if (!editor.hidden) {
          dateField.value = task.date || '';
          timeField.value = task.time || '';
          dateField.focus();
        }
      };
      editor.querySelector('.cancel').onclick = () => {
        edit.click();
        edit.focus();
      };
      editor.querySelector('.clear-date').onclick = () => {
        dateField.value = '';
        editor.requestSubmit();
      };
      editor.onsubmit = async event => {
        event.preventDefault();
        task.date = dateField.value;
        task.time = timeField.value;
        status.textContent = 'Дата и время задачи сохранены';
        if (!await saveTasks()) return;
        if (task.date !== selected) selectDay(task.date);
        render(task, index, '.reschedule');
      };
      checkbox.checked = task.completed;
      row.querySelector('.task-name').textContent = task.text;
      removeButton.setAttribute('aria-label', 'Удалить задачу «' + task.text + '»');

      checkbox.addEventListener('change', async () => {
        task.completed = checkbox.checked;
        status.textContent = task.completed ? 'Задача выполнена' : 'Задача снова активна';
        if (!await saveTasks()) return;
        render(task, index, 'input');
      });

      removeButton.addEventListener('click', async () => {
        const position = tasks.indexOf(task);
        recentlyDeleted = { task, position };
        tasks.splice(position, 1);
        status.textContent = 'Задача удалена';
        if (!await saveTasks()) return;
        render(task, index, '.delete');
      });

      return row;
    }

    function clearError() {
      formError.hidden = true;
      input.removeAttribute('aria-invalid');
      input.removeAttribute('aria-describedby');
    }

    input.addEventListener('input', clearError);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const value = input.value.trim();
      if (!value) {
        formError.hidden = false;
        input.setAttribute('aria-invalid', 'true');
        input.setAttribute('aria-describedby', 'form-error');
        input.focus();
        return;
      }

      tasks.unshift({ text: value, completed: false, date: selected, time: timeInput.value });
      if (!await saveTasks()) return;
      timeInput.value = '';
      if (activeFilter === 'completed') showFilter('all');
      input.value = '';
      clearError();
      status.textContent = 'Задача добавлена';
      render();
      input.focus();
    });

    filters.forEach(button => button.addEventListener('click', () => {
      showFilter(button.dataset.filter);
      render();
    }));

    window.addEventListener('hashchange', () => {
      selected = dayFromUrl();
      month = monthStart(selected || todayKey);
      activeFilter = filterFromUrl();
      render();
    });

    undoButton.addEventListener('click', async () => {
      if (!recentlyDeleted) return;
      const { task, position } = recentlyDeleted;
      tasks.splice(position, 0, task);
      recentlyDeleted = null;
      if (!await saveTasks()) return;
      if ((task.date || '') !== selected) selectDay(task.date || '');
      if (!matchesFilter(task)) showFilter('all');
      status.textContent = 'Задача возвращена в список';
      render(task, 0, 'input');
    });

    const today = document.querySelector('#today');
    function updateToday() {
      const current = new Date();
      const changed = todayKey !== dateKey(current);
      todayKey = dateKey(current);
      today.dateTime = todayKey;
      today.textContent = shortDate.format(current);
      if (changed) {
        selected = dayFromUrl();
        month = monthStart(selected || todayKey);
        render();
      }
    }
    updateToday();
    window.addEventListener('focus', updateToday);
    setInterval(updateToday, 30000);
    document.querySelector('.calendar').hidden = false;
    document.querySelector('#date-display').hidden = false;
    form.hidden = false;
    toolbar.hidden = false;
    initialize();
  </script>
  <?php endif; ?>
</body>
</html>
