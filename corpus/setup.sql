-- Base schema every corpus case runs against (CI loads this into a fresh database first).
CREATE TABLE users (
  id     int PRIMARY KEY,
  email  text,
  name   text,
  status text,
  a      int
);
CREATE TABLE orders (
  id      int PRIMARY KEY,
  user_id int,
  amount  numeric
);
CREATE TABLE sessions (id int PRIMARY KEY);
DO $$ BEGIN
  FOR i IN 1..12 LOOP
    EXECUTE format('CREATE TABLE t%s (id int PRIMARY KEY)', i);
  END LOOP;
END $$;

-- Columns of many types, for type-change cases and corpus/locks.tsv.
CREATE TABLE ty (
  id   int PRIMARY KEY,
  v10  varchar(10),
  n52  numeric(5,2),
  ts   timestamp,
  c5   char(5),
  vb   varbit(4),
  ci   cidr,
  i    int,
  js   json
);
CREATE INDEX ty_i ON ty (i);
