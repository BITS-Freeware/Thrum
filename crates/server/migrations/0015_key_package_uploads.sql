-- Every one-time key package a device has uploaded, by the SHA-256 of its
-- content (decision 0022). An upload of a package already listed here,
-- such as a request repeated after its response was lost, stores nothing,
-- even after the first copy was handed out, so the server never hands one
-- package out twice. Packages stored before this table existed are not
-- listed.
CREATE TABLE key_package_uploads (
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    content_hash TEXT NOT NULL,
    uploaded_at  INTEGER NOT NULL,
    PRIMARY KEY (device_id, content_hash)
);
