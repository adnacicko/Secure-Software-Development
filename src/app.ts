import express from "express";
import cookieParser from "cookie-parser"; 
import { router } from "./routes";
import path from "path";
import swaggerUi from "swagger-ui-express";
import { openApiSpec } from "./docs/openapi";
import { globalLimiter } from "./middlewares/rateLimit.middleware";

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());          
app.use(globalLimiter);
app.use("/front", express.static(path.join(__dirname, "..", "front")));
app.use("/ibu-sssd/api", router);
app.get("/api/docs.json", (_req, res) => res.json(openApiSpec));
app.use("/api/docs", swaggerUi.serve, swaggerUi.setup(openApiSpec));

export default app;