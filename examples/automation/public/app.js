(() => {
  const jobsLog = document.getElementById("jobs-log");
  const eventsLog = document.getElementById("events-log");
  const apiOut = document.getElementById("api-output");

  async function refresh() {
    const res = await fetch("/api/state");
    const data = await res.json();
    jobsLog.textContent = JSON.stringify(data.jobs || [], null, 2);
    eventsLog.textContent = JSON.stringify({ events: data.events || [], heartbeats: data.heartbeats || 0 }, null, 2);
  }

  async function post(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    apiOut.textContent = JSON.stringify({ status: res.status, data }, null, 2);
    setTimeout(refresh, 80);
  }

  document.getElementById("order-form").addEventListener("submit", (e) => {
    e.preventDefault();
    post("/api/orders", {
      customer: document.getElementById("order-customer").value,
      amount: parseFloat(document.getElementById("order-amount").value),
    });
  });

  document.getElementById("job-form").addEventListener("submit", (e) => {
    e.preventDefault();
    post("/api/jobs", { task: document.getElementById("job-task").value });
  });

  document.getElementById("emit-report-btn").addEventListener("click", () => post("/api/events/report"));
  document.getElementById("refresh-btn").addEventListener("click", refresh);
  refresh();
})();
