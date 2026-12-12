const netlifyApi = require("../netlify/functions/api");

module.exports = async (req, res) => {
  const event = {
    path: req.url.split("?")[0],
    httpMethod: req.method,
    headers: req.headers,
    body: req.body
      ? typeof req.body === "string"
        ? req.body
        : JSON.stringify(req.body)
      : "",
  };

  const result = await netlifyApi.handler(event);
  res.status(result.statusCode);
  if (result.headers) {
    for (const [key, value] of Object.entries(result.headers)) {
      res.setHeader(key, value);
    }
  }
  res.send(result.body);
};
