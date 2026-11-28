-- Третий бренд — партнёрская программа (роль affiliate, theGHub1/docs#262).
-- На общей базе платформы то же делает её миграция 480; автономной базе auth
-- нужно то же ограничение, иначе регистрация на бренде упадёт на CHECK.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_registration_brand_check;
ALTER TABLE users ADD CONSTRAINT users_registration_brand_check
    CHECK (registration_brand IN ('iamfree', 'topmember', 'affiliate'));
