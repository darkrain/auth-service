-- Ключи доступа партнёрской программы (theGHub1/docs#308). На общей базе
-- платформы таблицы создаёт миграция db 527 (с заявками, вложениями и
-- уведомлением); автономной базе auth нужны две, которые читает и пишет
-- регистрация: сам ключ и по какому ключу пришёл партнёр. Определения те же.
CREATE TABLE IF NOT EXISTS affiliate_access_keys (
    id                SERIAL PRIMARY KEY,
    name              TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 120),
    code              TEXT NOT NULL UNIQUE CHECK (code ~ '^[A-Z0-9][A-Z0-9-]{4,62}[A-Z0-9]$'),
    kind              TEXT NOT NULL CHECK (kind IN ('individual', 'community', 'blogger', 'affiliate', 'direct')),
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    max_registrations INTEGER CHECK (max_registrations IS NULL OR max_registrations > 0),
    expires_at        TIMESTAMPTZ,
    application_id    BIGINT,
    created_by        INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at       TIMESTAMPTZ,
    disabled_by       INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS affiliate_key_registrations (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    key_id      INTEGER NOT NULL REFERENCES affiliate_access_keys(id),
    source      TEXT NOT NULL DEFAULT 'registration' CHECK (source IN ('registration', 'staff')),
    attached_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS affiliate_key_registrations_key_idx ON affiliate_key_registrations (key_id);
