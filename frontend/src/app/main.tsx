import React from "react";
import { createRoot } from "react-dom/client";
import { HttpInspectionRepository } from "../data/http-inspection";
import { Inspector } from "./inspector";
import "./styles.css";

const repository = new HttpInspectionRepository();
createRoot(document.getElementById("root")!).render(<React.StrictMode><Inspector repository={repository}/></React.StrictMode>);
