<!-- wave_format: 2 -->

# Vulnerability 1: [idor_lookup]: `src/Example/InvoiceController.php:30`

* **Severity**: High
* **Confidence**: 9/10
* **Category**: idor_on_invoice_id
* **sink_kind**: idor_lookup
* **root_cause_family**: authz
* **enclosing_symbol**: Example\InvoiceController::show
* **sink_snippet**: |
    $invoice = $this->invoices->find($request->get('id'));
* **Description**: Synthetic: an invoice is loaded by a request id without an ownership check.
* **Exploitation scenario**: synthetic -- a signed-in user reads another tenant's invoice by id
* **Impact**: cross-tenant read
* **Recommendation**: scope the lookup to the current tenant
* **Discovered via**: checklist:auth.md

# Hardening 1: `src/Example/PartnerController.php:12`

* **sink_kind**: missing_authz
* **root_cause_family**: authz
* **enclosing_symbol**: Example\PartnerController::update
* **sink_snippet**: |
    $partner->setLabel($payload['label']);
* **text**: Synthetic: any holder of the shared integration key may relabel another partner's record.
* **condition_keys**: needs_trusted_integration_compromise
* **Discovered via**: checklist:auth.md

# Hardening 2: `src/Example/ExportService.php:44`

* **sink_kind**: race_condition
* **root_cause_family**: business_logic
* **enclosing_symbol**: Example\ExportService::cancel
* **sink_snippet**: |
    $this->jobs->cancel($payload['job_id']);
* **text**: Synthetic: a second caller can cancel an export job another caller queued.
* **condition_keys**: other:synthetic_requires_job_id
* **Discovered via**: checklist:business-logic.md

# Hardening 3: `src/Example/QueueConfig.php:8`

* **sink_kind**: unserialize_untrusted
* **root_cause_family**: deserialization
* **enclosing_symbol**: Example\QueueConfig::transport
* **sink_snippet**: |
    'serializer' => null,
* **text**: Synthetic: the queue transport keeps the native serializer; only in-process data reaches it.
* **condition_keys**: needs_separate_primitive
* **Discovered via**: checklist:serialization.md
