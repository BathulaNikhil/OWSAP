// SAST-lite fixture: risky sinks, on purpose.
const config = { theme: "dark" };

function render(data) {
  eval(data.script);
  document.getElementById("out").innerHTML = data.html;
  document.write("<hr>");
  const fn = new Function("return 1");
  return fn();
}
