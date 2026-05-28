DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='agents' AND column_name='customer_id') THEN
        ALTER TABLE agents ADD COLUMN customer_id VARCHAR(50) REFERENCES customers(id);
    END IF;
END $$;
