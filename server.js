// Main Server (server.js)
const express = require("express");
const http = require("http");
const cors = require("cors");
const socketIo = require("socket.io");

const { registerUser, loginUser } = require("./auth");
const { detectThreat } = require("./threatDetection");
const logger = require("./auditLogger");

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: { origin: "*" }
});

app.use(cors());
app.use(express.json());



app.post("/register", async (req, res) => {
    const user = await registerUser(req.body);
    res.json(user);
});

app.post("/login", async (req, res) => {
    const token = await loginUser(req.body);
    res.json({ token });
});


app.post("/monitor", (req, res) => {

    const data = req.body;

    const result = detectThreat(data);

    if(result.threat){

        logger.warn("Threat Detected: " + result.reason);

        io.emit("alert", {
            message: "Security Threat Detected",
            reason: result.reason
        });

        return res.json({
            status:"THREAT",
            reason: result.reason
        });
    }

    res.json({
        status:"SAFE"
    });

});


app.post("/reportIncident",(req,res)=>{

    logger.info("Incident Reported: " + req.body.description);

    res.json({
        status:"Incident Logged"
    })

});


server.listen(5000,()=>{
    console.log("Server running on port 5000");
});