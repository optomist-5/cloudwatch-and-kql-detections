# Practical Notes on Tuning Noisy Alarms

A few habits that helped keep alert queues manageable:

1. **Check recent history before picking a threshold:** Look at two to four weeks of normal traffic first so you know what routine backups, deploy jobs, or Monday morning login spikes look like.
2. **Keep health checks separate from security alerts:** A single brief CPU spike on an app server belongs on an ops dashboard, whereas a root or break-glass login should alert on the first hit.
3. **Scope maintenance windows narrowly:** Instead of turning an entire rule off during patching, filter out the specific account or host ID for the exact UTC change window on the ticket.
4. **Don't page without a runbook:** Before an alert is allowed to wake someone up or open a high-priority ticket, write down the top two benign causes, the first check to run, and who owns the system.
