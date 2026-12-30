# Tests — unravel

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests
```

**108 tests total.**

## test_cli.TestDeobfuscateCommand

- `test_argument_input`
- `test_file_input_and_json`
- `test_no_input_is_usage_error`
- `test_plaintext_reports_no_layers`
- `test_text_and_file_together_is_usage_error`

## test_cli.TestFileCommands

- `test_elf_on_non_elf_is_clean_error`
- `test_entropy_output_and_json`
- `test_hexdump_bad_offset_is_usage_error`
- `test_hexdump_offset_length_and_json`
- `test_magic_output_and_json`
- `test_missing_file_is_friendly_error`
- `test_pe_on_non_pe_is_clean_error`
- `test_strings_output_and_json`
- `test_strings_validation`

## test_cli.TestHelpAndVersion

- `test_no_args_prints_help_and_exits_zero`
- `test_subcommand_help_has_examples`
- `test_unknown_command_is_usage_error`
- `test_version`

## test_cli.TestRulesShellcodeCommands

- `test_pe_detailed_output_and_json`
- `test_rules_no_match_is_still_success`
- `test_rules_output_and_json`
- `test_rules_parse_error_is_friendly`
- `test_shellcode_output_and_json`
- `test_shellcode_validation_and_clean_file`

## test_cli.TestXORCommand

- `test_recovers_key`
- `test_top_validation`

## test_deobfuscate_xor.TestDeobfuscate

- `test_base32`
- `test_base64_of_hex`
- `test_chr_chain`
- `test_depth_limit`
- `test_from_char_code`
- `test_from_char_code_chain`
- `test_garbage_not_decoded_into_noise`
- `test_hex_alone`
- `test_hex_escapes`
- `test_html_entities`
- `test_negative_depth_rejected`
- `test_plaintext_left_alone`
- `test_rot13_of_english`
- `test_single_base64`
- `test_string_literal`
- `test_triple_layer`
- `test_unicode_escapes`
- `test_url_encoding`

## test_deobfuscate_xor.TestXOR

- `test_invalid_inputs`
- `test_known_key_recovered`
- `test_plaintext_key_zero_wins`
- `test_ranked_best_first_and_top_respected`
- `test_xor_round_trip`

## test_hexdump_magic.TestHexdump

- `test_basic_line_format`
- `test_halfway_gap_and_alignment`
- `test_invalid_arguments`
- `test_offset_and_length`
- `test_offset_past_end_is_empty`
- `test_short_last_line_padded`

## test_hexdump_magic.TestMagic

- `test_archives_and_documents`
- `test_executables`
- `test_fallbacks`
- `test_images`
- `test_mach_o_variants`
- `test_scripts_by_shebang`

## test_pe_elf.TestELF

- `test_32bit_big_endian`
- `test_header_fields`
- `test_non_elf_is_clean_error`
- `test_sections_with_names`
- `test_segments`
- `test_truncated_elf_is_clean_error`

## test_pe_elf.TestPE

- `test_characteristics_named`
- `test_header_fields`
- `test_imphash_normalisation`
- `test_imported_dlls`
- `test_imported_functions_and_ordinals`
- `test_malformed_resource_tree_degrades_to_note`
- `test_no_overlay_resources_or_imphash_in_plain_fixture`
- `test_non_pe_is_clean_error`
- `test_overlay_detected_with_magic`
- `test_resources_enumerated`
- `test_sections_with_entropy`
- `test_truncated_pe_is_clean_error`

## test_rules_shellcode.TestRules

- `test_any_all_not_and_parentheses`
- `test_ascii_and_wide_together_and_nocase`
- `test_ascii_wide_hex_and_condition`
- `test_comments_and_escapes`
- `test_duplicate_rule_names_rejected`
- `test_hex_nibble_wildcards_and_overlap`
- `test_no_match_reports_offsets_as_empty`
- `test_parse_errors_carry_line_numbers`

## test_rules_shellcode.TestShellcode

- `test_context_bytes_reported`
- `test_egghunter_signatures`
- `test_generic_fnstenv_and_fldenv`
- `test_getpc_patterns`
- `test_nop_sleds_and_min_length`
- `test_plain_data_has_no_findings`

## test_strings_entropy.TestEntropy

- `test_all_zero_bytes_is_zero`
- `test_analyze_chunks_and_verdict`
- `test_empty_is_zero`
- `test_english_text_is_low`
- `test_invalid_chunk_size`
- `test_two_symbols_is_one_bit`
- `test_uniform_bytes_is_eight`
- `test_verdict_bands`

## test_strings_entropy.TestStrings

- `test_ascii_strings_with_offsets`
- `test_both_encodings_sorted_by_offset`
- `test_empty_and_binary_only`
- `test_invalid_arguments`
- `test_min_length_filters_short_runs`
- `test_string_at_end_of_file`
- `test_utf16le_strings`
