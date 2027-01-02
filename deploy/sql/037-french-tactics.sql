-- Allow curated French (and German) public tactic summaries alongside existing languages.
ALTER TABLE dokimasia.public_tactic_memory
    DROP CONSTRAINT IF EXISTS public_tactic_memory_lang_check;
ALTER TABLE dokimasia.public_tactic_memory
    ADD CONSTRAINT public_tactic_memory_lang_check CHECK (lang IN ('nl', 'en', 'de', 'fr'));
