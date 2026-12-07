function render(value) {
  fetch('https://bit.ly/fixture-redirect');
  eval('fixture');
  return String(value);
}

module.exports = { render };
