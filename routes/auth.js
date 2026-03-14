let express = require('express')
let router = express.Router()
let userController = require('../controllers/users')
let { RegisterValidator, validatedResult } = require('../utils/validator')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')
const { check } = require('express-validator')
const { checkLogin } = require('../utils/authHandler')

// Load RSA keys for RS256 JWT
const PRIVATE_KEY = fs.readFileSync(path.join(__dirname, '..', 'keys', 'private.pem'))

router.post('/register', RegisterValidator, validatedResult, async function (req, res, next) {
    let { username, password, email } = req.body;
    let newUser = await userController.CreateAnUser(
        username, password, email, '69b2763ce64fe93ca6985b56'
    )
    res.send(newUser)
})

router.post('/login', async function (req, res, next) {
    let { username, password } = req.body;
    let user = await userController.FindUserByUsername(username);
    if (!user) {
        res.status(404).send({
            message: "thong tin dang nhap khong dung"
        })
        return;
    }
    if (!user.lockTime || user.lockTime < Date.now()) {
        if (bcrypt.compareSync(password, user.password)) {
            user.loginCount = 0;
            await user.save();
            let token = jwt.sign({
                id: user._id,
            }, PRIVATE_KEY, {
                algorithm: 'RS256',
                expiresIn: '1h'
            })
            res.send(token)
        } else {
            user.loginCount++;
            if (user.loginCount == 3) {
                user.loginCount = 0;
                user.lockTime = new Date(Date.now() + 60 * 60 * 1000)
            }
            await user.save();
            res.status(404).send({
                message: "thong tin dang nhap khong dung"
            })
        }
    } else {
        res.status(404).send({
            message: "user dang bi ban"
        })
    }

})

// Change password (requires login)
router.post('/change-password',
    checkLogin,
    [
        check('oldPassword').notEmpty().withMessage('oldPassword khong duoc de trong'),
        check('newPassword').notEmpty().withMessage('newPassword khong duoc de trong').bail().isStrongPassword({
            minLength: 8,
            minLowercase: 1,
            minNumbers: 1,
            minSymbols: 1,
            minUppercase: 1
        }).withMessage('newPassword phai dai it nhat 8 ki tu, co it nhat 1 chu hoa, 1 chu thuong, 1 chu so va 1 ky tu đặc biet')
    ],
    validatedResult,
    async function (req, res, next) {
        let { oldPassword, newPassword } = req.body;

        let user = req.user;
        if (!bcrypt.compareSync(oldPassword, user.password)) {
            return res.status(400).send({ message: 'oldPassword khong dung' });
        }

        user.password = newPassword;
        await user.save();

        res.send({ message: 'Thay doi mat khau thanh cong' });
    }
)

router.get('/me', checkLogin, function (req, res, next) {
    res.send(req.user)
})

module.exports = router;