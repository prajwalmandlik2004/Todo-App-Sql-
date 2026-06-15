const express = require("express");
const {Pool} = require("pg");
const bcrypt = require("bcrypt");
const z = require("zod");

require("dotenv").config();

const pool = new Pool({
    connectionString: process.env.DB_URL
});

const app = express();
app.use(express.json());

// Input Validation - Using zod
const SignupSchema = z.object({
    username : z.string().min(3),
    password : z.string().min(6),
    email : z.string().email()
});

app.post("/signup", async(req, res) => {
    // Input Validation :-
    // 2nd Best way :- Using zod library in typescript/js
    const {data, success, error} = SignupSchema.safeParse(req.body);       // will do all input validation
    if(!success){
        res.status(403).json({
            message : "Incorrect inputs", error: JSON.parse(error)
        });
        return;
    }
   
    const username = data.username;
    const email = data.email;
    const password = data.password;

    
    // 1st way (Manual inout validation) -> not good- basic way by checking the type of each input data
    /*
    if(typeof username !== "string" || typeof email !== "string" || typeof password !== "string"){
        res.status(403).json({
            message : "Input incorrect"
        })
        return;
    } 
    if(username.length < 3 || password.length < 4 || email.length < 4){
        res.status(403).json({
            message : "Input length is not valid or short"
        });
        return;
    }
        */


     // never store user password in plaintext, store hashed version of it 
    const hashedPassword = await bcrypt.hash(password,10);  // first generate random salt & then hashes

    // BAD :- A very bad way to do sql using 'pg' --- This is vulnerable to SQL INJECTION
    // console.log("INSERT INTO users (username, email, password) VALUES ('" + username +"','" + email + "','" + password + "')");
    // console.log(`INSERT INTO users (username, email, password) VALUES ('${username}', '${email}', '${password})'`);
    // const response = await pool.query(`INSERT INTO users (username, email, password) VALUES ('${username}', '${email}', '${hashedPassword}') RETURNING id;`);

    // better way to avoid vulnerability like sql injection
    const response = await pool.query(`INSERT INTO users (username, email, password) VALUES ($1, $2, $3) RETURNING id;`, [username, email, hashedPassword]);
    console.log(response);

    res.json({
        message: "Signup done Successfully",
        id: response.rows[0].id
    })
})

app.post("/signin", async(req, res) => {
    const email = req.body.email;
    const password = req.body.password;

    // first way to comapre/check valid password -> which is WRONG 
    const hashedPassword = await bcrypt.hash(password, 10);         //diff hash -> for every time, it generate diff random salt & adds to password

    // correct way -> first get password from email, then decrypt & check
    // const response = await pool.query(`SELECT * from users where email='${email}'`);    // not safe -> can lead to sql injection
    const response = await pool.query(`SELECT * FROM users WHERE email=$1`, [email]);

    const userExists = response.rows[0];
    
    if(!userExists){
        res.status(403).json({
            message : "User with email does not exists"
        });
        return;
    }

    const isValidUser = await bcrypt.compare(password, userExists.password);    // compare - It first gets the salt from the hashed password, append salt to plain password , hashes it & then compares with plain password

    if(!isValidUser){
        res.status(403).json({
            message : "Incorrect password"
        })
        return;
    }

    res.json({
        // send jwt token
        message: "User logged in Successfully"
    })
    
});

app.post("todos", (req, res) => {

})

app.get("/", (req, res) => {
    res.send("Welcome Todo-Sql app")
});

app.listen(3000, () => {
    console.log("App started on port 3000");
})