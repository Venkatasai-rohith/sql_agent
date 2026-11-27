import os
from sqlalchemy import create_engine, text

ADMIN_URL = os.environ["ADMIN_DATABASE_URL"]
AGENT_PASSWORD = "readonly_pass_123"

def setup_database() -> None:
    engine = create_engine(ADMIN_URL)

    with engine.begin() as conn:
        conn.execute(text("""
        DROP TABLE IF EXISTS orders;
        DROP TABLE IF EXISTS customers;
        DROP TABLE IF EXISTS employee_salaries;
        
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            city TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL
            );
            
        CREATE TABLE orders (
                order_id INTEGER PRIMARY KEY,
                customer_id INTEGER NOT NULL REFERENCES customers(customer_id),
                category TEXT NOT NULL,
                amount_inr NUMERIC(10, 2) NOT NULL,
                status TEXT NOT NULL,
                order_date DATE NOT NULL
            );

            CREATE TABLE employee_salaries (
                emp_id INTEGER PRIMARY KEY,
                emp_name TEXT NOT NULL,
                role TEXT NOT NULL,
                salary_inr NUMERIC(12, 2) NOT NULL
            );
        """))

        conn.execute(text("""
            INSERT INTO customers VALUES
                (1, 'Aarav Sharma', 'Bengaluru', 'aarav.sharma@example.com', '9876543210'),
                (2, 'Priya Nair', 'Hyderabad', 'priya.nair@example.com', '9123456780'),
                (3, 'Rohan Verma', 'Mumbai', 'rohan.verma@example.com', '9988776655'),
                (4, 'Sneha Reddy', 'Bengaluru', 'sneha.reddy@example.com', '9012345678');

            INSERT INTO orders VALUES
                (101, 1, 'Electronics', 18500.00, 'delivered', '2026-10-02'),
                (102, 2, 'Apparel', 3200.00, 'returned', '2026-10-05'),
                (103, 1, 'Books', 1450.00, 'delivered', '2026-10-12'),
                (104, 3, 'Electronics', 42000.00, 'returned', '2026-10-18'),
                (105, 4, 'Home', 6800.00, 'delivered', '2026-11-01'),
                (106, 2, 'Electronics', 12900.00, 'delivered', '2026-11-08');

            INSERT INTO employee_salaries VALUES
                (1, 'Vikram Rao', 'Engineering Manager', 3800000.00),
                (2, 'Ananya Iyer', 'Senior ML Engineer', 2900000.00);
                """))

        # 3. Create restricted read-only role, or sync its password if it already exists
        conn.execute(text(f"""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agent_readonly') THEN
                    CREATE ROLE agent_readonly LOGIN PASSWORD '{AGENT_PASSWORD}';
                ELSE
                    ALTER ROLE agent_readonly WITH LOGIN PASSWORD '{AGENT_PASSWORD}';
                END IF;
            END
            $$;
        """))

        conn.execute(text("""
            REVOKE ALL ON DATABASE sql_agent_demo FROM agent_readonly;
            REVOKE ALL ON SCHEMA public FROM agent_readonly;
            REVOKE ALL ON ALL TABLES IN SCHEMA public FROM agent_readonly;

            GRANT CONNECT ON DATABASE sql_agent_demo TO agent_readonly;
            GRANT USAGE ON SCHEMA public TO agent_readonly;
            GRANT SELECT ON TABLE customers, orders TO agent_readonly;
        """))

        print("Database seeded and 'agent_readonly' role configured.")

        if __name__ == "__main__":
            setup_database()