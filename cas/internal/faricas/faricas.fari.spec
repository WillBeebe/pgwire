generator g_min_epochs
    kind int_range
    output Int64
    min_int 0
    max_int 64
end

property fence_monotonicity
    forall m: Int64 from g_min_epochs
    invariant prop_fence_epoch_i64(m)
    max_cases 64
    shrink_max_steps 8
end

scenario cas_wal_rpc_boundaries
    entry spec_cas_entry
    seed 42
    event at 0ms call 0
    assert cas_rules spec_cas_suite() == true
    assert wal_rpc spec_wal_and_rpc_suite() == true
    assert pg_status spec_pg_and_status_suite() == true
end
