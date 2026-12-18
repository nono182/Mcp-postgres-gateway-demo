-- Fictional demo data.
INSERT INTO customers (name, email, country) VALUES
  ('Alpine Outdoor GmbH', 'orders@alpine-outdoor.example', 'DE'),
  ('Boulangerie Martin', 'contact@boulangerie-martin.example', 'FR'),
  ('Cascade Coffee Co.', 'hello@cascade-coffee.example', 'US'),
  ('Delta Robotics', 'procurement@delta-robotics.example', 'NL'),
  ('Martinez & Sons', 'billing@martinez-sons.example', 'ES');
INSERT INTO orders (customer_id, status, total_cents) VALUES
  (1, 'paid', 129900), (1, 'shipped', 45000), (2, 'pending', 8900),
  (2, 'delivered', 15600), (3, 'pending', 230000), (4, 'cancelled', 99000),
  (5, 'paid', 12000), (5, 'pending', 4500);
