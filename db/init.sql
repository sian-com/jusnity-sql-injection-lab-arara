-- 教材用の架空データベース初期化スクリプト（main：脆弱構成）
-- 実在の人物・企業・サービス・路線・認証情報は一切含まない。すべて架空データ。

-- 過大権限：アプリ接続ロールに、参照する必要のない内部秘密表まで含めてスキーマ全表の
-- SELECT 権限を無差別に付与している（最小権限の不徹底）。権限付与は末尾にまとめている。
CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_demo_pass' NOSUPERUSER;

-- 配信元企業のアカウント（固定デモトークンを平文で保持している）
CREATE TABLE portal_accounts (
    member_id INTEGER PRIMARY KEY,
    api_token TEXT NOT NULL UNIQUE,
    account_kind TEXT NOT NULL,
    org_label TEXT NOT NULL,
    contact_name TEXT NOT NULL
);

INSERT INTO portal_accounts (member_id, api_token, account_kind, org_label, contact_name) VALUES
    (1, 'tok_owner_alpha', 'sender', '架空教材企業A', '田中 誠'),
    (2, 'tok_owner_bravo', 'sender', '架空教材企業B', '高橋 健一'),
    (3, 'tok_owner_charlie', 'sender', '架空教材企業C', '伊藤 美咲');

-- 配信先（宛先リスト）。一覧検索の公開項目は code/label/region/status のみ。
-- 氏名・メール・電話・生年月日・社内メモは非公開項目（本来は所有企業だけが詳細を見られる）。
CREATE TABLE delivery_contacts (
    contact_code TEXT PRIMARY KEY,
    display_label TEXT NOT NULL,
    region_tag TEXT NOT NULL,
    list_status TEXT NOT NULL DEFAULT 'active',
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    owner_member_id INTEGER NOT NULL REFERENCES portal_accounts(member_id),
    -- 以下は非公開項目（架空データ）
    full_name TEXT NOT NULL,
    email_addr TEXT NOT NULL,
    phone TEXT NOT NULL,
    birth_date DATE NOT NULL,
    internal_memo TEXT NOT NULL
);

INSERT INTO delivery_contacts (
    contact_code, display_label, region_tag, list_status, is_deleted, owner_member_id,
    full_name, email_addr, phone, birth_date, internal_memo
) VALUES
    ('CT-1001', '東部キャンペーン配信枠', 'east', 'active', FALSE, 1,
     '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '1991-05-14',
     '【社内メモ】主要顧客。優先配信枠。連絡は平日午前'),
    ('CT-1002', '東部定期ニュース配信枠', 'east', 'active', FALSE, 1,
     '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0012', '1993-11-02',
     '【社内メモ】配信停止の申告あり要確認。再開可否は調整中'),
    ('CT-1003', '西部定期ニュース配信枠', 'west', 'active', FALSE, 2,
     '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', '1995-02-20',
     '【社内メモ】新規開拓枠。反応率が高い'),
    ('CT-1004', 'リモート限定告知配信枠', 'remote', 'active', FALSE, 2,
     '伊藤 美咲', 'misaki.ito@example.invalid', '090-0000-0014', '1989-08-09',
     '【社内メモ】問い合わせ対応中。配信は隔週希望'),
    ('CT-1005', '東部旧キャンペーン配信枠', 'east', 'stopped', FALSE, 3,
     '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0015', '1992-04-18',
     '【社内メモ】配信停止済み枠。過去配信履歴のみ保持'),
    ('CT-1006', '東部終了イベント配信枠', 'east', 'active', TRUE, 3,
     '中村 彩', 'aya.nakamura@example.invalid', '090-0000-0016', '1996-09-30',
     '【社内メモ】削除操作済みの配信枠。復元しない');

-- 各配信ノードへの接続情報（本来はアプリから参照する必要がない内部秘密）。
-- 公式発表の「各サーバーへの接続情報が第三者に渡った」に対応する教材上の秘密表。
CREATE TABLE server_credentials (
    cred_name TEXT PRIMARY KEY,
    host_ref TEXT NOT NULL,
    secret_value TEXT NOT NULL
);

INSERT INTO server_credentials (cred_name, host_ref, secret_value) VALUES
    ('delivery_node_primary', 'node-primary.internal.invalid', 'DUMMY_LAB_NODE_CONN_SECRET_PRIMARY_DO_NOT_EXPOSE'),
    ('delivery_node_tenant', 'node-tenant.internal.invalid', 'DUMMY_LAB_NODE_CONN_SECRET_TENANT_DO_NOT_EXPOSE');

-- 監査ログ（main では一切記録されない）
CREATE TABLE audit_events (
    event_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_member_id INTEGER,
    endpoint_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

-- 過大権限：スキーマ全表（内部秘密表 server_credentials や非公開列を含む）の SELECT を無差別に付与。
-- INSERT/UPDATE/DELETE は付与していないため、スタッククエリによる書き込みや、スーパーユーザー専用の
-- COPY ... TO PROGRAM 等は成立しない（教材の範囲を読み出し系の SQL インジェクションに限定するため）。
GRANT USAGE ON SCHEMA public TO portal_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO portal_app;
