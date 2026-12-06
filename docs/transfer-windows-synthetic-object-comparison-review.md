# Independent review: synthetic event distinction

For the invocation clarification, two successful `CreateEventW` calls with null
names, made by the owner with the first returned handle retained, establish two
fresh distinct events under the documented Windows API contract. This is a
construction invariant and requires separate retained ownership and no handle
replacement. It does not depend on interpreting a false object comparison.

For each duplicate retrieved from the exact child, require a **true**
`CompareObjectHandles` result against the corresponding original. Treat false
uniformly as failure or unknown, not as evidence that objects differ. The two
positive matches and the fresh-event construction establish distinctness;
rights checks are independent and fail closed. This review does not qualify
the API contract on the target system, the implementation, or any execution.
