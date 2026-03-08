exports.detectThreat = (data)=>{

    if(data.failedAttempts > 5){
        return {
            threat:true,
            reason:"Multiple Failed Login Attempts"
        }
    }

    if(data.ip === "blacklisted"){
        return {
            threat:true,
            reason:"Blacklisted IP Access"
        }
    }

    if(data.requestRate > 100){
        return {
            threat:true,
            reason:"Possible DDoS Attack"
        }
    }

    return { threat:false };

}